//! The firewall/NAT [`Applier`]: renders every filter and NAT row in the
//! config store into ONE nftables transaction and loads it atomically.
//!
//! This replaces the old in-memory `RuleManager` path, where every rule
//! lived only in a process's memory (lost on restart) and the boot unit
//! applied an empty ruleset.
//!
//! - Atomic: the script starts with `add table` + `delete table`, then
//!   recreates the base chains and all rules, all inside one `nft -f`
//!   run. nft either commits all of it or nothing, so a bad rule can never
//!   leave the box half-configured.
//! - Interface roles: `@wan`, `@lan`, `@optN` in `interface_in`/
//!   `interface_out` resolve to the interfaces carrying that role in the
//!   store (one nft rule per interface). An unassigned role skips the
//!   rule with a warning -- it is never widened to "any interface".
//!   `@mgmt` (anti-lockout) resolves to LAN, else WAN, else any interface.
//! - Fail closed: an accept rule that cannot be rendered is skipped (the
//!   chain policy is drop); a drop/reject rule that cannot be rendered, or
//!   an nft failure, aborts the apply. If the kernel had no Patronus table
//!   (boot), a lockdown ruleset (base chains + anti-lockout only) is
//!   loaded so the box is neither wide open nor unreachable.

use crate::aliases::{alias_map, load_aliases, sets_script};
use crate::nftables::{
    self, base_table_script, echo_default_script, policy_chain_script, render_filter_rule,
    render_nat_rule, render_policy_rule, rule_to_nft_command, NatContext, TABLE,
};
use crate::schedule::{load_schedules, now as schedule_now};
use async_trait::async_trait;
use patronus_config::applier::{Applier, ApplyReport, Phase};
use patronus_config::declarative::{
    AddressSpec, DeclarativeConfig, Direction, ResourceKind, ResourceSpec, RuleAction,
};
use patronus_config::store::{ConfigStore, RuleOrigin};
use patronus_core::types::{
    ChainType, FirewallAction, FirewallRule, NatRule, NatType, PortSpec, Protocol,
};
use patronus_core::{Error, Result};
use std::collections::BTreeMap;

/// Firewall + NAT applier (boot phase [`Phase::Firewall`]).
#[derive(Debug, Default, Clone, Copy)]
pub struct FirewallApplier;

/// role -> interfaces
type Roles = BTreeMap<String, Vec<String>>;

async fn load_roles(store: &ConfigStore) -> Result<Roles> {
    let mut roles = Roles::new();
    for (name, role) in store.interface_roles().await? {
        roles.entry(role).or_default().push(name);
    }
    Ok(roles)
}

/// Devices behind the IPv4 gateways of lane E's `route_gateways` table
/// (device names, or roles resolved through `roles`; unassigned roles are
/// skipped).
async fn gateway_interfaces(store: &ConfigStore, roles: &Roles) -> Result<Vec<String>> {
    let rows = sqlx::query(
        "SELECT DISTINCT interface FROM route_gateways WHERE family = 'inet' ORDER BY interface",
    )
    .fetch_all(store.pool()?)
    .await
    .map_err(|e| Error::Config(format!("read gateways: {e}")))?;
    let mut out = Vec::new();
    for r in rows {
        let spec: String = sqlx::Row::get(&r, 0);
        match spec.strip_prefix('@') {
            Some(role) => out.extend(
                roles
                    .get(&role.to_ascii_lowercase())
                    .cloned()
                    .unwrap_or_default(),
            ),
            None => out.push(spec),
        }
    }
    Ok(out)
}

/// Devices the automatic outbound NAT covers: the WAN role plus every
/// interface an IPv4 gateway sits behind.
async fn nat_devices(store: &ConfigStore, roles: &Roles) -> Result<Vec<String>> {
    let mut v: Vec<String> = roles.get("wan").cloned().unwrap_or_default();
    for dev in gateway_interfaces(store, roles).await? {
        if !v.contains(&dev) {
            v.push(dev);
        }
    }
    Ok(v)
}

/// [`nat_devices`] for the UI ("automatic outbound NAT covers ...").
pub async fn auto_nat_devices(store: &ConfigStore) -> Result<Vec<String>> {
    nat_devices(store, &load_roles(store).await?).await
}

/// Resolve one interface field. `Ok(None)` = an unassigned role (skip the
/// rule); `Ok(Some(v))` = the concrete values (`None` inside = no match).
fn resolve_iface(value: &Option<String>, roles: &Roles) -> Option<Vec<Option<String>>> {
    let Some(v) = value else {
        return Some(vec![None]);
    };
    let Some(role) = v.strip_prefix('@') else {
        return Some(vec![Some(v.clone())]);
    };
    let role = role.to_ascii_lowercase();
    let named = |r: &str| roles.get(r).filter(|v| !v.is_empty()).cloned();
    if role == "mgmt" {
        // a dedicated management network (role `mgmt`) first, else LAN, else WAN
        return Some(
            match named("mgmt")
                .or_else(|| named("lan"))
                .or_else(|| named("wan"))
            {
                Some(names) => names.into_iter().map(Some).collect(),
                None => vec![None],
            },
        );
    }
    named(&role).map(|names| names.into_iter().map(Some).collect())
}

/// [`resolve_iface`] for fields that may be a list or an interface group (`@lan,@wan`,
/// `@group:trusted`, see [`crate::ifgroups`]). A single device or role keeps the one-rule-per-device
/// expansion; lists and groups give one value that renders as an nft set. `missing` collects the
/// tokens that resolved to nothing (the caller warns; an unassigned role never widens a rule).
fn resolve_field(
    value: &Option<String>,
    roles: &Roles,
    groups: &[crate::ifgroups::InterfaceGroup],
    missing: &mut Vec<String>,
) -> Option<Vec<Option<String>>> {
    let toks = value
        .as_deref()
        .map(crate::ifgroups::tokens)
        .unwrap_or_default();
    if toks.len() <= 1 && !toks.iter().any(|t| crate::ifgroups::group_of(t).is_some()) {
        let r = resolve_iface(value, roles);
        if let (None, Some(v)) = (&r, value) {
            missing.push(v.clone());
        }
        return r;
    }
    match crate::ifgroups::resolve(value, roles, groups, missing) {
        crate::ifgroups::Resolved::Any => Some(vec![None]),
        crate::ifgroups::Resolved::Values(v) => Some(v.into_iter().map(Some).collect()),
        crate::ifgroups::Resolved::Nothing => None,
    }
}

/// The (inbound, outbound) interface pairs one rule renders for. A floating rule with direction
/// "any" (`either`) matches its list on the inbound OR the outbound side.
fn iface_pairs(
    rule: &FirewallRule,
    ins: &[Option<String>],
    outs: &[Option<String>],
) -> Vec<(Option<String>, Option<String>)> {
    let mut v = Vec::new();
    if rule.either && rule.interface_out.is_none() {
        for i in ins {
            if rule.chain != ChainType::Output {
                v.push((i.clone(), None));
            }
            if rule.chain != ChainType::Input && i.is_some() {
                v.push((None, i.clone()));
            }
        }
        return v;
    }
    for i in ins {
        for o in outs {
            v.push((i.clone(), o.clone()));
        }
    }
    v
}

/// `system_config` key holding the outbound NAT mode.
pub const OUTBOUND_NAT_MODE_KEY: &str = "firewall.outbound_nat_mode";

/// How outbound (source) NAT is generated -- the pfSense/OPNsense model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OutboundNatMode {
    /// Only the automatic rules: IPv4 masquerade on every WAN interface.
    Automatic,
    /// Manual outbound rules first, then the automatic ones (default).
    Hybrid,
    /// Only the manual outbound rules.
    Manual,
    /// No outbound NAT at all.
    Disabled,
}

impl OutboundNatMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Automatic => "automatic",
            Self::Hybrid => "hybrid",
            Self::Manual => "manual",
            Self::Disabled => "disabled",
        }
    }
    pub fn parse(s: &str) -> Result<Self> {
        Ok(match s.trim().to_ascii_lowercase().as_str() {
            "automatic" | "auto" => Self::Automatic,
            "hybrid" => Self::Hybrid,
            "manual" => Self::Manual,
            "disabled" | "off" | "none" => Self::Disabled,
            o => {
                return Err(Error::Config(format!(
                    "Invalid outbound NAT mode {o:?} (automatic, hybrid, manual or disabled)"
                )))
            }
        })
    }
    fn auto_rules(&self) -> bool {
        matches!(self, Self::Automatic | Self::Hybrid)
    }
    fn manual_rules(&self) -> bool {
        matches!(self, Self::Hybrid | Self::Manual)
    }
}

/// The stored outbound NAT mode (default: hybrid).
pub async fn outbound_nat_mode(store: &ConfigStore) -> Result<OutboundNatMode> {
    match store.load_system_config(OUTBOUND_NAT_MODE_KEY).await? {
        Some(v) => OutboundNatMode::parse(&v),
        None => Ok(OutboundNatMode::Hybrid),
    }
}

/// Store the outbound NAT mode (the caller re-applies).
pub async fn set_outbound_nat_mode(store: &ConfigStore, mode: OutboundNatMode) -> Result<()> {
    store
        .save_system_config(OUTBOUND_NAT_MODE_KEY, mode.as_str())
        .await
}

/// fe80::/10: link-local addresses are not what a LAN client dials.
fn is_link_local_v6(ip: &std::net::Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

/// Addresses configured on an interface (for NAT reflection).
fn interface_addresses(name: &str) -> Vec<std::net::IpAddr> {
    let Ok(addrs) = nix::ifaddrs::getifaddrs() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for a in addrs.filter(|a| a.interface_name == name) {
        let Some(sa) = a.address else { continue };
        if let Some(v4) = sa.as_sockaddr_in() {
            out.push(std::net::IpAddr::V4(v4.ip()));
        } else if let Some(v6) = sa.as_sockaddr_in6() {
            let ip = v6.ip();
            if !is_link_local_v6(&ip) {
                out.push(std::net::IpAddr::V6(ip));
            }
        }
    }
    out
}

/// Append the threat-feed rules; returns how many.
fn push_threat_rules(script: &mut String, aliases: &[crate::aliases::Alias]) -> usize {
    let rules = crate::feeds::threat_rules(aliases);
    for l in &rules {
        script.push_str(l);
        script.push('\n');
    }
    rules.len()
}

/// A dedicated management network (role `mgmt`) with `firewall.mgmt_only`
/// on: SSH and the web UI answer only there. Rendered right after the
/// anti-lockout accept, ahead of every user/default rule (an "allow LAN to
/// firewall" rule must not open them on the LAN again). Empty without a
/// `mgmt` role or with the setting off.
pub fn mgmt_only_rules(
    roles: &BTreeMap<String, Vec<String>>,
    on: bool,
    ssh_port: u16,
    web_ports: &[u16],
) -> Vec<String> {
    let Some(devs) = roles.get("mgmt").filter(|v| !v.is_empty()) else {
        return Vec::new();
    };
    if !on {
        return Vec::new();
    }
    let devs: Vec<&String> = devs
        .iter()
        .filter(|d| crate::nftables::is_valid_interface_name(d))
        .collect();
    if devs.is_empty() {
        return Vec::new();
    }
    let mut ports = vec![ssh_port];
    for p in web_ports {
        if !ports.contains(p) {
            ports.push(*p);
        }
    }
    let devs = devs
        .iter()
        .map(|d| format!("\"{d}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let ports = ports
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    vec![format!(
        "add rule {TABLE} input iifname != {{ {devs} }} tcp dport {{ {ports} }} counter drop comment \"Management network only: SSH and web UI\""
    )]
}

fn push_lines(script: &mut String, lines: &[String]) -> usize {
    for l in lines {
        script.push_str(l);
        script.push('\n');
    }
    lines.len()
}

/// Is a NAT rule an outbound (source NAT) rule, governed by the mode?
fn is_outbound(t: &NatType) -> bool {
    matches!(t, NatType::Masquerade | NatType::Snat { .. })
}

/// Rendered ruleset plus what went into it.
pub struct Rendered {
    pub script: String,
    pub report: ApplyReport,
}

impl FirewallApplier {
    /// Render the full ruleset for the store. `lockdown` keeps only system
    /// (anti-lockout) rules and no NAT.
    pub async fn render_script(&self, store: &ConfigStore, lockdown: bool) -> Result<Rendered> {
        self.render_script_at(store, lockdown, schedule_now()).await
    }

    /// [`Self::render_script`] with schedules evaluated at `at`.
    pub async fn render_script_at(
        &self,
        store: &ConfigStore,
        lockdown: bool,
        at: chrono::NaiveDateTime,
    ) -> Result<Rendered> {
        let roles = load_roles(store).await?;
        let mut report = ApplyReport::default();
        let mut script = String::new();
        script.push_str(&format!("add table {TABLE}\ndelete table {TABLE}\n"));
        script.push_str(&base_table_script());

        let (aliases, schedules) = if lockdown {
            (Vec::new(), Vec::new())
        } else {
            (load_aliases(store).await?, load_schedules(store).await?)
        };
        script.push_str(&sets_script(&aliases)?);
        // interface groups: one nft set each (empty in lockdown: system rules never use them)
        let groups = if lockdown {
            Vec::new()
        } else {
            crate::ifgroups::load(store).await?
        };
        script.push_str(&crate::ifgroups::sets_script(TABLE, &groups, &roles));
        let amap = alias_map(&aliases);
        // WAN source guard (block private / bogon sources), ahead of every rule
        if !lockdown {
            let g = crate::wanguard::load(store).await?;
            let devs = roles.get("wan").cloned().unwrap_or_default();
            let ws = crate::wanguard::script(g, &devs, crate::feeds::NFLOG_GROUP);
            if !ws.is_empty() {
                script.push_str(&ws);
                report.applied(format!(
                    "WAN guard on {}: {}{}",
                    devs.join(", "),
                    if g.block_private { "private " } else { "" },
                    if g.block_bogons { "bogon " } else { "" }
                ));
            } else if g.any() {
                report.warn("WAN guard is on but no interface has the WAN role".to_string());
            }
        }
        // fw4-style hardening: head rules go before every other rule
        let hard = if lockdown {
            Default::default()
        } else {
            crate::hardening::render(&crate::hardening::load(store).await?, &roles)
        };
        script.push_str(&hard.head);

        let (mut nfilter, mut nnat, mut nsched) = (0usize, 0usize, 0usize);
        // policy routing (lane E contract): gateway/group name -> mark
        let marks = if lockdown {
            Default::default()
        } else {
            patronus_config::policy::policy_marks(store).await?
        };
        let mut policy = String::new();
        // lane B: threat-intelligence feeds drop right after the system
        // (anti-lockout) rules, ahead of everything the user wrote
        let mut threat_done = lockdown;
        let ssh_port = patronus_config::defaults::ssh_port(store).await;
        let web = patronus_config::webui::resolve(Some(store)).await;
        let mgmt_drop = if lockdown {
            Vec::new()
        } else {
            mgmt_only_rules(
                &roles,
                patronus_config::defaults::mgmt_only(store).await,
                ssh_port,
                &web.all_ports(),
            )
        };
        for (mut rule, origin) in store.load_firewall_rules_with_origin().await? {
            patronus_config::defaults::follow_ssh_port(&mut rule, origin, ssh_port);
            patronus_config::webui::follow_web_ports(&mut rule, origin, &web);
            patronus_config::mgmt::follow_upstream_ports(&mut rule, origin, ssh_port, &web);
            if !threat_done && origin != RuleOrigin::System {
                threat_done = true;
                nfilter += push_lines(&mut script, &mgmt_drop);
                nfilter += push_threat_rules(&mut script, &aliases);
            }
            if !rule.enabled || (lockdown && origin != RuleOrigin::System) {
                continue;
            }
            let label = format!("rule {} {:?}", rule.id.unwrap_or(0), rule.name);
            if let Some(sname) = &rule.schedule {
                match schedules.iter().find(|s| &s.name == sname) {
                    Some(s) if s.is_active_at(at) => {}
                    Some(_) => {
                        nsched += 1;
                        continue;
                    }
                    // A rule naming a missing schedule: an allow is not
                    // granted, a block keeps blocking (fail closed).
                    None if rule.action == FirewallAction::Accept => {
                        report.warn(format!(
                            "{label} skipped: its schedule {sname:?} does not exist"
                        ));
                        continue;
                    }
                    None => report.warn(format!(
                        "{label}: its schedule {sname:?} does not exist; enforcing it always"
                    )),
                }
            }
            let mut missing = Vec::new();
            let (Some(ins), Some(outs)) = (
                resolve_field(&rule.interface_in, &roles, &groups, &mut missing),
                resolve_field(&rule.interface_out, &roles, &groups, &mut missing),
            ) else {
                report.warn(format!(
                    "{label} skipped: its interface ({}) is not assigned to any interface",
                    missing.join(", ")
                ));
                continue;
            };
            if !missing.is_empty() {
                report.warn(format!(
                    "{label}: {} is not assigned to any interface; the rule applies to the others only",
                    missing.join(", ")
                ));
            }
            {
                for (i, o) in iface_pairs(&rule, &ins, &outs) {
                    let mut r = rule.clone();
                    r.interface_in = i.clone();
                    r.interface_out = o.clone();
                    if r.comment.is_none() {
                        r.comment = Some(r.name.clone());
                    }
                    match render_filter_rule(&r, &amap) {
                        Ok(lines) => {
                            for l in lines {
                                script.push_str(&l);
                                script.push('\n');
                                nfilter += 1;
                            }
                            if let Some(g) = &rule.gateway {
                                match marks.get(g) {
                                    Some(m) => match render_policy_rule(&r, &amap, *m) {
                                        Ok(pl) => {
                                            for l in pl {
                                                policy.push_str(&l);
                                                policy.push('\n');
                                            }
                                        }
                                        Err(e) => {
                                            report.warn(format!("{label}: no policy routing ({e})"))
                                        }
                                    },
                                    None => report.warn(format!(
                                        "{label}: gateway {g:?} does not exist; its traffic \
                                         follows the default route"
                                    )),
                                }
                            }
                        }
                        Err(e) if rule.action == FirewallAction::Accept => {
                            report.warn(format!("{label} skipped (cannot render: {e})"));
                        }
                        Err(e) => {
                            return Err(Error::Firewall(format!(
                                "{label} is a {} rule that cannot be rendered, refusing to \
                                 load a ruleset without it: {e}",
                                rule.action
                            )))
                        }
                    }
                }
            }
        }

        if !threat_done {
            nfilter += push_lines(&mut script, &mgmt_drop);
            nfilter += push_threat_rules(&mut script, &aliases);
        }
        if !lockdown {
            let wans: Vec<(String, u32)> = patronus_config::policy::reply_wans(store)
                .await?
                .into_iter()
                .map(|w| (w.dev, w.mark))
                .collect();
            if !wans.is_empty() {
                script.push_str(&nftables::reply_routing_script(&wans));
                report.applied(format!(
                    "reply routing on {}",
                    wans.iter()
                        .map(|(d, _)| d.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
        }
        if !policy.is_empty() {
            script.push_str(&policy_chain_script());
            script.push_str(&policy);
        }
        // lane F: VPN listen ports, IPsec SA traffic, IPsec NAT exemption
        let mut vpn = if lockdown {
            crate::vpn_rules::VpnRules::default()
        } else {
            crate::vpn_rules::vpn_rules(store).await?
        };
        // lane G: VRRP and connection-state sync between the HA nodes
        if !lockdown {
            vpn.filter.extend(crate::ha_rules::ha_rules(store).await?);
            // IGMP proxy, NAT64, L2TP, inline IDS
            let sr = crate::svc_rules::svc_rules(store).await?;
            vpn.filter.extend(sr.filter);
            vpn.nat_exempt.extend(sr.nat_exempt);
            vpn.nat_pre.extend(sr.nat_pre);
        }
        for l in &vpn.filter {
            script.push_str(l);
            script.push('\n');
            nfilter += 1;
        }
        if !lockdown {
            let mode = outbound_nat_mode(store).await?;
            let mut forward_tail = String::new();
            let mut pre = String::new();
            let mut post = String::new();
            // IPsec site-to-site traffic must not be masqueraded (lane F)
            for l in &vpn.nat_exempt {
                post.push_str(l);
                post.push('\n');
                nnat += 1;
            }
            for l in &vpn.nat_pre {
                pre.push_str(l);
                pre.push('\n');
                nnat += 1;
            }
            for (rule, _) in store.load_nat_rules_with_origin().await? {
                if !rule.enabled || (is_outbound(&rule.nat_type) && !mode.manual_rules()) {
                    continue;
                }
                let label = format!("NAT rule {} {:?}", rule.id.unwrap_or(0), rule.name);
                let mut missing = Vec::new();
                let (Some(ins), Some(outs)) = (
                    resolve_field(&rule.interface_in, &roles, &groups, &mut missing),
                    resolve_field(&rule.interface_out, &roles, &groups, &mut missing),
                ) else {
                    report.warn(format!(
                        "{label} skipped: its interface ({}) is not assigned to any interface",
                        missing.join(", ")
                    ));
                    continue;
                };
                if !missing.is_empty() {
                    report.warn(format!(
                        "{label}: {} is not assigned to any interface; the rule applies to the others only",
                        missing.join(", ")
                    ));
                }
                for i in &ins {
                    for o in &outs {
                        let mut r = rule.clone();
                        r.interface_in = i.clone();
                        r.interface_out = o.clone();
                        if r.comment.is_none() {
                            r.comment = Some(r.name.clone());
                        }
                        let ctx = NatContext {
                            inbound_addresses: i
                                .as_deref()
                                .map(interface_addresses)
                                .unwrap_or_default(),
                        };
                        match render_nat_rule(&r, &amap, &ctx) {
                            Ok(l) => {
                                nnat += 1;
                                if r.reflection && ctx.inbound_addresses.is_empty() {
                                    report.warn(format!(
                                        "{label}: NAT reflection needs an address on {}",
                                        i.as_deref().unwrap_or("?")
                                    ));
                                }
                                for x in l.prerouting {
                                    pre.push_str(&x);
                                    pre.push('\n');
                                }
                                for x in l.postrouting {
                                    post.push_str(&x);
                                    post.push('\n');
                                }
                                for x in l.forward {
                                    forward_tail.push_str(&x);
                                    forward_tail.push('\n');
                                }
                            }
                            Err(e) => report.warn(format!("{label} skipped (cannot render: {e})")),
                        }
                    }
                }
            }
            if mode.auto_rules() {
                // every WAN, plus every interface an IPv4 gateway sits behind
                // (a second uplink on OPTn: multi-WAN, lane E) -- the
                // pfSense rule "interfaces with a gateway get outbound NAT"
                let nat_devs = nat_devices(store, &roles).await?;
                for wan in &nat_devs {
                    if !nftables::is_valid_interface_name(wan) {
                        report.warn(format!(
                            "WAN interface {wan:?}: invalid name, no outbound NAT"
                        ));
                        continue;
                    }
                    // Leading `meta nfproto ipv4`: IPv6 is routed, not NATed.
                    post.push_str(&format!(
                        "add rule {TABLE} postrouting meta nfproto ipv4 oifname \"{wan}\" \
                         masquerade comment \"Automatic outbound NAT\"\n"
                    ));
                    nnat += 1;
                }
            }
            // port-forward accepts go after the user's filter rules, so a
            // user block (e.g. an abusive source alias) still wins
            script.push_str(&forward_tail);
            script.push_str(&pre);
            script.push_str(&post);
            report.applied(format!("outbound NAT mode {}", mode.as_str()));
        }
        report.applied(format!(
            "{nfilter} filter rule(s), {nnat} NAT rule(s), {} alias(es)",
            aliases.len()
        ));
        // ping answers by default, but only after every user rule had its say
        script.push_str(&echo_default_script());
        // count what reaches the end of a chain (the default policy decides it),
        // and log (rate limited) what the default policy drops, last of all.
        // Blocks are logged unless the admin switched it off.
        if !lockdown {
            let on = store
                .load_system_config(crate::feeds::CFG_LOG_DEFAULT_DENY)
                .await?
                .map(|v| v != "0")
                .unwrap_or(true);
            let rate = store
                .load_system_config(crate::feeds::CFG_LOG_DEFAULT_DENY_RATE)
                .await?
                .and_then(|v| v.parse::<u32>().ok())
                .map(|n| n.clamp(1, 1000))
                .unwrap_or(5);
            for chain in ["input", "forward"] {
                script.push_str(&format!(
                    "add rule {TABLE} {chain} counter comment \"Default policy #d-{chain}\"\n"
                ));
                if on {
                    script.push_str(&format!(
                        "add rule {TABLE} {chain} limit rate {rate}/second burst {} packets \
                         log prefix \"patronus[default] drop: \" group {}\n",
                        rate * 4,
                        crate::feeds::NFLOG_GROUP
                    ));
                }
            }
            if on {
                report.applied("default-deny logging on".to_string());
            }
        }
        if nsched > 0 {
            report.applied(format!(
                "{nsched} scheduled rule(s) inactive at {}",
                at.format("%a %H:%M")
            ));
        }
        // blocked inbound traffic from WAN: reject instead of the drop policy
        script.push_str(&hard.tail);
        for w in hard.warnings {
            report.warn(w);
        }
        for l in hard.applied {
            report.applied(l);
        }
        let mut script = if lockdown {
            script
        } else {
            via_ha_identity_devices(
                &via_vrf_devices(&script, &vrf_members(store).await),
                &ha_identity_devices(store).await,
            )
        };
        if !lockdown {
            // device segmentation: own table at priority -10, same atomic transaction
            let sr = crate::seg_rules::seg_rules(store).await?;
            script.push_str(&sr.script);
            for w in sr.warnings {
                report.warn(w);
            }
            if sr.active {
                report.applied(format!(
                    "device segmentation: default-deny isolation, {} device(s)",
                    sr.devices
                ));
            }
        }
        // IPv6 allow setting: own table in the same transaction (IPv4 is never touched)
        let v6 = patronus_config::defaults::ipv6_allow(store).await;
        script.push_str(&crate::ipv6::script(v6));
        if !v6 {
            report
                .applied("IPv6 not allowed: every IPv6 packet but loopback is dropped".to_string());
        }
        Ok(Rendered { script, report })
    }
}

/// (member device, VRF device) pairs from the store; empty when VRF is not
/// configured (or the table does not exist yet).
async fn vrf_members(store: &ConfigStore) -> Vec<(String, String)> {
    use sqlx::Row;
    let Ok(pool) = store.pool() else {
        return Vec::new();
    };
    sqlx::query(
        "SELECT m.interface, m.vrf FROM vrf_members m JOIN vrf_instances v ON v.name = m.vrf",
    )
    .fetch_all(pool)
    .await
    .map(|rows| {
        rows.iter()
            .map(|r| {
                (
                    r.get::<String, _>(0),
                    format!("vrf-{}", r.get::<String, _>(1)),
                )
            })
            .collect()
    })
    .unwrap_or_default()
}

/// The kernel hands local traffic that arrives on a VRF member to the INPUT
/// hook with the VRF device as the input interface, so `input iifname "eth1"`
/// never matches a member of a VRF: the management UI, DNS, DHCP and every
/// service rule would go dark. Input rules for a member also match its VRF
/// device. (Forwarded traffic still shows the member itself.)
pub fn via_vrf_devices(script: &str, members: &[(String, String)]) -> String {
    if members.is_empty() {
        return script.to_string();
    }
    let mut out = String::with_capacity(script.len() + 64);
    for line in script.lines() {
        let mut l = line.to_string();
        if let Some(pos) = line.find(" input iifname \"") {
            for (dev, vrf) in members {
                let needle = format!(" input iifname \"{dev}\" ");
                if line[pos..].starts_with(&needle) {
                    l = line.replacen(
                        &needle,
                        &format!(" input iifname {{ \"{dev}\", \"{vrf}\" }} "),
                        1,
                    );
                    break;
                }
            }
        }
        out.push_str(&l);
        out.push('\n');
    }
    out
}

/// HA v2 puts the shared router identity on macvlan children of the LAN NIC (`hav4_<vrid>`, `hav6_<vrid>`; the names
/// must match `patronus_network::ha_identity::vmac_ifname`). Traffic sent to the shared MAC (clients whose gateway is the
/// virtual IP) then arrives and leaves on those devices, not on the NIC, so a rule that names the NIC would stop matching
/// for exactly the clients HA is for. (NIC, [its identity devices]) pairs from the store; empty when HA v2 is off.
async fn ha_identity_devices(store: &ConfigStore) -> Vec<(String, Vec<String>)> {
    use sqlx::Row;
    let Ok(pool) = store.pool() else {
        return Vec::new();
    };
    let on = sqlx::query("SELECT value FROM lan_settings WHERE key = 'ha.v2'")
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
        .map(|r| matches!(r.get::<String, _>(0).trim(), "1" | "true" | "yes" | "on"))
        .unwrap_or(false);
    if !on {
        return Vec::new();
    }
    let Ok(rows) = sqlx::query(
        "SELECT interface, vrid FROM ha_vips WHERE enabled != 0 AND mode != 'alias' ORDER BY name",
    )
    .fetch_all(pool)
    .await
    else {
        return Vec::new();
    };
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    for r in rows {
        let spec: String = r.get(0);
        let vrid = r.get::<i64, _>(1);
        let devs = match spec.strip_prefix('@') {
            Some(role) => store.interfaces_with_role(role).await.unwrap_or_default(),
            None => vec![spec],
        };
        for d in devs {
            let ids = vec![format!("hav4_{vrid}"), format!("hav6_{vrid}")];
            match out.iter_mut().find(|(b, _)| *b == d) {
                Some((_, v)) => {
                    for i in ids {
                        if !v.contains(&i) {
                            v.push(i);
                        }
                    }
                }
                None => out.push((d, ids)),
            }
        }
    }
    out
}

/// Every `iifname`/`oifname` match (single name or set) that names a NIC with an HA identity also names its identity
/// devices. Rules of other devices and every other token stay as they are.
pub fn via_ha_identity_devices(script: &str, ids: &[(String, Vec<String>)]) -> String {
    if ids.is_empty() {
        return script.to_string();
    }
    let mut out = String::with_capacity(script.len() + 128);
    for line in script.lines() {
        let mut rest = line;
        let mut l = String::with_capacity(line.len() + 64);
        while let Some((pos, kw_len)) = ["iifname ", "oifname "]
            .iter()
            .filter_map(|k| rest.find(k).map(|p| (p, k.len())))
            .min_by_key(|(p, _)| *p)
        {
            let head = pos + kw_len;
            l.push_str(&rest[..head]);
            let tail = &rest[head..];
            // the operand: "x" or { "x", "y" }
            let (operand, after) = if let Some(t) = tail.strip_prefix('{') {
                match t.find('}') {
                    Some(e) => (&tail[..e + 2], &tail[e + 2..]),
                    None => (tail, ""),
                }
            } else if let Some(q) = tail.strip_prefix('"') {
                match q.find('"') {
                    Some(e) => (&tail[..e + 2], &tail[e + 2..]),
                    None => (tail, ""),
                }
            } else {
                // unquoted (a set reference, @name): leave it
                l.push_str(tail);
                rest = "";
                break;
            };
            let mut names: Vec<String> = operand
                .split('"')
                .skip(1)
                .step_by(2)
                .map(|x| x.to_string())
                .collect();
            let mut extra = false;
            for (base, devs) in ids {
                if names.contains(base) {
                    for d in devs {
                        if !names.contains(d) {
                            names.push(d.clone());
                            extra = true;
                        }
                    }
                }
            }
            if extra {
                let q: Vec<String> = names.iter().map(|n| format!("\"{n}\"")).collect();
                l.push_str(&format!("{{ {} }}", q.join(", ")));
            } else {
                l.push_str(operand);
            }
            rest = after;
        }
        l.push_str(rest);
        out.push_str(&l);
        out.push('\n');
    }
    out
}

impl FirewallApplier {
    /// The lockdown ruleset: base chains (policy drop) plus anti-lockout
    /// only, no NAT. Built from the built-in anti-lockout definition and the
    /// interface roles -- never from the stored rules -- so it still loads
    /// when the stored rules are what failed (a damaged row, a rule from a
    /// newer version). If even the roles can't be read, anti-lockout is
    /// open on every interface: reachable beats locked out, and nothing is
    /// forwarded either way.
    pub async fn render_lockdown(&self, store: &ConfigStore) -> String {
        self.render_lockdown_except(store, None).await
    }

    /// [`render_lockdown`](Self::render_lockdown) that never opens anti-lockout access on the
    /// devices in `exclude`, and never on "any interface" (NIC identity: a port carried by the
    /// wrong NIC must not get management access, and an empty result means console only).
    pub async fn render_lockdown_except(
        &self,
        store: &ConfigStore,
        exclude: Option<&std::collections::BTreeSet<String>>,
    ) -> String {
        let roles = load_roles(store).await.unwrap_or_default();
        let mut script = format!("add table {TABLE}\ndelete table {TABLE}\n");
        script.push_str(&base_table_script());
        let ssh_port = patronus_config::defaults::ssh_port(store).await;
        let web = patronus_config::webui::resolve(Some(store)).await;
        // the unit's upstream-LAN management rules (router tier) stay reachable in lockdown too
        let stored_mgmt = store
            .load_firewall_rules_with_origin()
            .await
            .unwrap_or_default()
            .into_iter()
            .filter(|(r, _)| {
                r.name
                    .starts_with(patronus_config::mgmt::UPSTREAM_RULE_PREFIX)
            });
        for (mut rule, origin) in patronus_config::defaults::default_filter_rules()
            .into_iter()
            .chain(stored_mgmt)
        {
            if origin != RuleOrigin::System {
                continue;
            }
            patronus_config::defaults::follow_ssh_port(&mut rule, origin, ssh_port);
            patronus_config::webui::follow_web_ports(&mut rule, origin, &web);
            patronus_config::mgmt::follow_upstream_ports(&mut rule, origin, ssh_port, &web);
            for i in resolve_iface(&rule.interface_in, &roles).unwrap_or_else(|| vec![None]) {
                if let Some(ex) = exclude {
                    match &i {
                        Some(dev) if !ex.contains(dev) => {}
                        _ => continue,
                    }
                }
                let mut r = rule.clone();
                r.interface_in = i;
                r.comment = Some(r.name.clone());
                if let Ok(cmd) = rule_to_nft_command(&r) {
                    script.push_str(&cmd);
                    script.push('\n');
                }
            }
        }
        script.push_str(&echo_default_script());
        script.push_str(&crate::ipv6::script(
            patronus_config::defaults::ipv6_allow(store).await,
        ));
        script
    }
}

impl FirewallApplier {
    /// Load the lockdown ruleset ([`render_lockdown`](Self::render_lockdown)).
    /// If even that cannot be loaded, switch forwarding off and return the
    /// error: a box without any ruleset must at least not route.
    pub async fn load_lockdown(&self, store: &ConfigStore) -> Result<()> {
        self.load_lockdown_except(store, None).await
    }

    /// [`load_lockdown`](Self::load_lockdown) with
    /// [`render_lockdown_except`](Self::render_lockdown_except).
    pub async fn load_lockdown_except(
        &self,
        store: &ConfigStore,
        exclude: Option<&std::collections::BTreeSet<String>>,
    ) -> Result<()> {
        let lock = self.render_lockdown_except(store, exclude).await;
        nftables::execute_nft_script(&lock)
            .map(|_| ())
            .map_err(|e| {
                let off = disable_forwarding(std::path::Path::new("/proc/sys"));
                Error::Firewall(format!(
                    "the lockdown ruleset failed too: {e}; forwarding switched off ({})",
                    off.join(", ")
                ))
            })
    }
}

fn table_exists() -> bool {
    nftables::list_table().is_ok()
}

impl FirewallApplier {
    /// True while a Patronus ruleset is loaded in the kernel. A failed apply must then leave it
    /// alone: replacing it with the lockdown set would remove every user rule and NAT entry.
    pub fn ruleset_loaded() -> bool {
        table_exists()
    }
}

/// Last resort when no ruleset at all could be loaded: stop routing, so a
/// box without a firewall at least does not forward between WAN and LAN.
/// Returns what was switched off.
pub fn disable_forwarding(proc_sys: &std::path::Path) -> Vec<String> {
    let mut off = Vec::new();
    for key in ["net/ipv4/ip_forward", "net/ipv6/conf/all/forwarding"] {
        if std::fs::write(proc_sys.join(key), "0\n").is_ok() {
            off.push(key.replace('/', "."));
        }
    }
    off
}

/// br_netfilter keys that push *bridged* frames through the inet hooks.
const BRIDGE_NF_KEYS: [&str; 3] = [
    "net/bridge/bridge-nf-call-iptables",
    "net/bridge/bridge-nf-call-ip6tables",
    "net/bridge/bridge-nf-call-arptables",
];

/// A Patronus bridge is a layer-2 switch: frames between its member ports
/// are not routed and must not meet the routed `forward` policy (drop).
/// When the `br_netfilter` module is loaded (Docker and many distros load
/// it; a new network namespace then starts with `bridge-nf-call-*=1`), the
/// kernel would push every bridged frame through `inet patronus forward`,
/// where nothing matches `br0 -> br0` and the policy drops it: hosts on the
/// same bridge could no longer reach each other. Switch those hooks off at
/// every firewall apply (also catches a module loaded after boot); with the
/// module absent the keys don't exist and nothing is touched. Returns the
/// keys that were changed.
pub fn bridges_stay_layer2(proc_sys: &std::path::Path) -> Vec<String> {
    let mut changed = Vec::new();
    for key in BRIDGE_NF_KEYS {
        let path = proc_sys.join(key);
        let Ok(v) = std::fs::read_to_string(&path) else {
            continue; // module not loaded
        };
        if v.trim() == "0" {
            continue;
        }
        if let Err(e) = std::fs::write(&path, "0\n") {
            tracing::warn!("could not set {key} = 0: {e}");
        } else {
            changed.push(key.replace('/', "."));
        }
    }
    changed
}

#[async_trait]
impl Applier for FirewallApplier {
    fn name(&self) -> &'static str {
        "firewall"
    }

    fn phase(&self) -> Phase {
        Phase::Firewall
    }

    async fn apply(&self, store: &ConfigStore) -> Result<ApplyReport> {
        let had_table = table_exists();
        let full = self.render_script(store, false).await;
        let err = match full {
            Ok(r) => match nftables::execute_nft_script(&r.script) {
                Ok(_) => {
                    let mut report = r.report;
                    let l2 = bridges_stay_layer2(std::path::Path::new("/proc/sys"));
                    if !l2.is_empty() {
                        report.applied(format!(
                            "bridged traffic kept out of the routed filter ({} = 0)",
                            l2.join(", ")
                        ));
                    }
                    tracing::info!("firewall applied: {}", report.applied.join("; "));
                    return Ok(report);
                }
                Err(e) => e,
            },
            Err(e) => e,
        };
        if had_table {
            // nft rolled the transaction back: the previous ruleset is
            // still loaded and enforcing.
            return Err(Error::Firewall(format!(
                "{err} (previous ruleset left in place)"
            )));
        }
        // Nothing was loaded before (boot): don't leave the box open. The
        // lockdown ruleset does not read the stored rules, so it loads even
        // when they are what failed (this used to `?` out of the same
        // failing render and leave a booted box with no ruleset at all and
        // forwarding on).
        match self.load_lockdown(store).await {
            Ok(()) => Err(Error::Firewall(format!(
                "{err} (lockdown ruleset loaded: only anti-lockout access is allowed)"
            ))),
            Err(e2) => Err(Error::Firewall(format!("{err}; {e2}"))),
        }
    }

    async fn render(&self, store: &ConfigStore) -> Result<String> {
        let r = self.render_script(store, false).await?;
        let mut out = r.script;
        for w in r.report.warnings {
            out.push_str(&format!("# warning: {w}\n"));
        }
        Ok(out)
    }

    async fn teardown(&self) -> Result<()> {
        if table_exists() {
            nftables::delete_table()?;
        }
        // the segmentation table goes with it (best effort: it may not exist)
        let _ = nftables::execute_nft_command(&["delete", "table", "inet", "patronus_seg"]);
        Ok(())
    }

    fn resource_kinds(&self) -> &'static [ResourceKind] {
        &[
            ResourceKind::FirewallRule,
            ResourceKind::NatRule,
            ResourceKind::Alias,
            ResourceKind::InterfaceGroup,
        ]
    }

    async fn upsert_resource(&self, store: &ConfigStore, config: &DeclarativeConfig) -> Result<()> {
        let name = &config.metadata.name;
        if config.kind == ResourceKind::Alias {
            return upsert_alias_resource(store, config).await;
        }
        if config.kind == ResourceKind::InterfaceGroup {
            let spec = patronus_config::declarative::spec_value(config)?;
            let members: Vec<String> = spec
                .get("members")
                .and_then(|m| m.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            return crate::ifgroups::save(
                store,
                &crate::ifgroups::InterfaceGroup {
                    name: name.clone(),
                    description: config.metadata.description.clone(),
                    members,
                },
            )
            .await;
        }
        let (filters, nats, schedule) = declarative_to_rules(config)?;
        store.delete_rules_by_name(RuleOrigin::Gitops, name).await?;
        if let Some(s) = &schedule {
            crate::schedule::save_schedule(store, s).await?;
        }
        for r in filters {
            store.insert_firewall_rule(&r, RuleOrigin::Gitops).await?;
        }
        for r in nats {
            store.insert_nat_rule(&r, RuleOrigin::Gitops).await?;
        }
        Ok(())
    }

    async fn delete_resource(
        &self,
        store: &ConfigStore,
        kind: &ResourceKind,
        name: &str,
    ) -> Result<()> {
        if *kind == ResourceKind::InterfaceGroup {
            // a rule that still names the group keeps it (its own delete runs in the same pass)
            return match crate::ifgroups::get(store, name).await? {
                Some(_) => crate::ifgroups::delete(store, name).await,
                None => Ok(()),
            };
        }
        if *kind == ResourceKind::Alias {
            // a rule that still names the alias keeps it alive (the repository
            // deleted both: the rule's own delete runs in the same pass)
            return match crate::aliases::get_alias(store, name).await? {
                Some(_) => crate::aliases::delete_alias(store, name).await,
                None => Ok(()),
            };
        }
        store.delete_rules_by_name(RuleOrigin::Gitops, name).await?;
        let sched = gitops_schedule_name(name);
        if crate::schedule::load_schedules(store)
            .await?
            .iter()
            .any(|s| s.name == sched)
        {
            crate::schedule::delete_schedule(store, &sched).await?;
        }
        Ok(())
    }
}

/// `kind: Alias` from a repository.
///
/// ```yaml
/// spec:
///   type: geoip              # host | port | geoip | urltable | urltable_ports
///   entries: [CN, RU]        # addresses / ports / countries / the URL
///   url: https://...         # urltable (instead of entries)
///   refresh_secs: 86400
///   max_entries: 100000
///   source: { kind: threat, url: ..., direction: both }   # a threat feed (name ti_<id>)
///   description: ...
/// ```
async fn upsert_alias_resource(store: &ConfigStore, config: &DeclarativeConfig) -> Result<()> {
    #[derive(serde::Deserialize)]
    struct Spec {
        #[serde(rename = "type", default = "host_type")]
        alias_type: String,
        #[serde(default)]
        entries: Vec<String>,
        #[serde(default)]
        url: Option<String>,
        #[serde(default)]
        refresh_secs: Option<u64>,
        #[serde(default)]
        max_entries: Option<u64>,
        #[serde(default)]
        description: Option<String>,
        #[serde(default)]
        source: Option<crate::aliases::AliasSource>,
    }
    fn host_type() -> String {
        "host".into()
    }
    let name = &config.metadata.name;
    let v = patronus_config::declarative::spec_value(config)?;
    let s: Spec = serde_json::from_value(v.clone())
        .map_err(|e| Error::Config(format!("Invalid alias {name}: {e}")))?;
    let mut source = s.source;
    if source.is_none() && (s.url.is_some() || s.refresh_secs.is_some() || s.max_entries.is_some())
    {
        let mut x = crate::aliases::AliasSource::new(crate::feeds::KIND_URL);
        x.url = s.url.clone();
        source = Some(x);
    }
    if let (Some(x), Some(u)) = (source.as_mut(), s.url.as_ref()) {
        x.url.get_or_insert_with(|| u.clone());
    }
    if let Some(x) = source.as_mut() {
        if let Some(r) = s.refresh_secs {
            x.refresh_secs = r;
        }
        if let Some(m) = s.max_entries {
            x.max_entries = m;
        }
    }
    let mut a = crate::feeds::build_alias(
        name,
        &s.alias_type,
        s.entries,
        s.description
            .or_else(|| config.metadata.description.clone()),
        source,
    )?;
    // a self-filling alias keeps what it fetched until its next refresh
    if a.source.is_some() {
        if let Some(old) = crate::aliases::get_alias(store, name).await? {
            if old.kind == a.kind {
                a.entries = old.entries;
            }
        }
    }
    crate::aliases::save_alias(store, &a).await
}

fn protocol_of(p: Option<&str>) -> Result<Option<Protocol>> {
    Ok(match p.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") | Some("any") | Some("all") => None,
        Some("tcp") => Some(Protocol::Tcp),
        Some("udp") => Some(Protocol::Udp),
        Some("icmp") => Some(Protocol::Icmp),
        Some(o) => return Err(Error::Config(format!("Invalid protocol {o:?}"))),
    })
}

/// Port alternatives of an AddressSpec (one nft rule per alternative).
fn port_specs(a: &AddressSpec) -> Vec<Option<PortSpec>> {
    let mut v: Vec<Option<PortSpec>> = Vec::new();
    match a.ports.as_deref() {
        Some([p]) => v.push(Some(PortSpec::Single(*p))),
        Some(ps) if !ps.is_empty() => v.push(Some(PortSpec::Multiple(ps.to_vec()))),
        _ => {}
    }
    for r in a.port_ranges.iter().flatten() {
        v.push(Some(PortSpec::Range(r.start, r.end)));
    }
    if v.is_empty() {
        v.push(None);
    }
    v
}

/// Name of the schedule a GitOps rule's inline `schedule:` becomes.
pub fn gitops_schedule_name(resource: &str) -> String {
    let mut n: String = format!("gitops_{resource}")
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    n.truncate(31);
    n
}

/// Translate a declarative FirewallRule/NatRule into store rows (plus the
/// schedule an inline `schedule:` becomes).
pub fn declarative_to_rules(
    config: &DeclarativeConfig,
) -> Result<(
    Vec<FirewallRule>,
    Vec<NatRule>,
    Option<crate::schedule::Schedule>,
)> {
    let name = config.metadata.name.clone();
    match &config.spec {
        ResourceSpec::FirewallRule(s) => {
            let schedule = match &s.schedule {
                None => None,
                Some(sp) => Some(
                    crate::schedule::Schedule {
                        name: gitops_schedule_name(&name),
                        days: sp.days.clone().unwrap_or_else(|| {
                            ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
                                .iter()
                                .map(|d| d.to_string())
                                .collect()
                        }),
                        start: sp
                            .time_range
                            .as_ref()
                            .map(|t| t.start.clone())
                            .unwrap_or_else(|| "00:00".into()),
                        end: sp
                            .time_range
                            .as_ref()
                            .map(|t| t.end.clone())
                            .unwrap_or_else(|| "00:00".into()),
                        description: Some(format!("gitops:{name}")),
                    }
                    .validated()
                    .map_err(|e| Error::Config(format!("{name}: {e}")))?,
                ),
            };
            if s.gateway.is_some() && !matches!(s.action, RuleAction::Allow) {
                return Err(Error::Config(format!(
                    "{name}: a gateway (policy routing) needs action allow"
                )));
            }
            let action = match s.action {
                RuleAction::Allow => FirewallAction::Accept,
                RuleAction::Deny => FirewallAction::Drop,
                RuleAction::Reject => FirewallAction::Reject,
            };
            let protocol = protocol_of(s.protocol.as_deref())?;
            // Inbound on an interface = traffic entering it, whether for
            // the firewall itself (input) or passing through (forward).
            let placements: Vec<(ChainType, bool)> =
                match s.direction.clone().unwrap_or(Direction::Inbound) {
                    Direction::Inbound => {
                        vec![(ChainType::Input, true), (ChainType::Forward, true)]
                    }
                    Direction::Outbound => {
                        vec![(ChainType::Forward, false), (ChainType::Output, false)]
                    }
                    Direction::Both => vec![
                        (ChainType::Input, true),
                        (ChainType::Forward, true),
                        (ChainType::Forward, false),
                        (ChainType::Output, false),
                    ],
                };
            let mut out = Vec::new();
            for (chain, inbound) in placements {
                for sport in port_specs(&s.source) {
                    for dport in port_specs(&s.destination) {
                        let mut r = FirewallRule::new(name.clone(), chain.clone(), action.clone());
                        r.enabled = s.enabled;
                        r.source = s.source.address.clone();
                        r.destination = s.destination.address.clone();
                        r.protocol = protocol.clone();
                        r.sport = sport.clone();
                        r.dport = dport;
                        if inbound {
                            r.interface_in = s.interface.clone();
                        } else {
                            r.interface_out = s.interface.clone();
                        }
                        r.comment = Some(format!("gitops:{name}"));
                        r.log = s.log;
                        r.schedule = schedule.as_ref().map(|x| x.name.clone());
                        // policy routing steers traffic entering the router
                        if inbound && chain == ChainType::Forward {
                            r.gateway = s.gateway.clone();
                        }
                        out.push(r);
                    }
                }
            }
            Ok((out, Vec::new(), schedule))
        }
        ResourceSpec::NatRule(s) => {
            use patronus_config::declarative::NatType as D;
            let to_addr = || -> Result<std::net::IpAddr> {
                s.translation
                    .as_ref()
                    .and_then(|t| t.address.as_deref())
                    .ok_or_else(|| {
                        Error::Config(format!("{name}: translation.address is required"))
                    })?
                    .parse()
                    .map_err(|_| {
                        Error::Config(format!("{name}: translation.address must be an IP address"))
                    })
            };
            let mut base = NatRule::new(name.clone(), NatType::Masquerade);
            base.enabled = s.enabled;
            base.source = s.source.address.clone();
            base.destination = s.destination.address.clone();
            base.comment = Some(format!("gitops:{name}"));
            let mut out = Vec::new();
            match s.nat_type {
                D::Masquerade => {
                    base.interface_out = Some(s.interface.clone());
                    out.push(base);
                }
                D::Snat => {
                    base.nat_type = NatType::Snat {
                        to_address: to_addr()?,
                    };
                    base.interface_out = Some(s.interface.clone());
                    out.push(base);
                }
                D::Dnat => {
                    base.interface_in = Some(s.interface.clone());
                    let to_port = s
                        .translation
                        .as_ref()
                        .and_then(|t| t.ports.as_ref())
                        .and_then(|p| p.first().copied());
                    base.nat_type = NatType::Dnat {
                        to_address: to_addr()?,
                        to_port,
                    };
                    let ports: Vec<Option<PortSpec>> = port_specs(&s.destination);
                    for dport in ports {
                        if dport.is_some() {
                            // A port forward without a protocol field: TCP and UDP.
                            for p in [Protocol::Tcp, Protocol::Udp] {
                                let mut r = base.clone();
                                r.protocol = Some(p);
                                r.dport = dport.clone();
                                out.push(r);
                            }
                        } else {
                            out.push(base.clone());
                        }
                    }
                }
                D::Redirect => {
                    return Err(Error::Config(format!(
                        "{name}: redirect NAT is not supported by the firewall applier yet"
                    )))
                }
            }
            Ok((Vec::new(), out, None))
        }
        _ => Err(Error::Config(format!(
            "{name}: {:?} is not a firewall resource",
            config.kind
        ))),
    }
}

#[cfg(test)]
mod tests {
    /// The script as it read before hit counters: no `counter` before a verdict,
    /// no `#r12` / `#n3` tag at the end of a comment (those are asserted in
    /// `hit_counters_and_tags_render`).
    fn flat(script: &str) -> String {
        let mut out = String::new();
        for l in script.lines() {
            if !(l.contains(" #r") || l.contains(" #n") || l.contains("\"#r") || l.contains("\"#n"))
            {
                out.push_str(l);
                out.push('\n');
                continue;
            }
            let mut l = l.replace(" counter ", " ");
            for pat in [" comment \"#r", " comment \"#n"] {
                if let Some(i) = l.find(pat) {
                    if l[i..].matches('"').count() == 2 && l.ends_with('"') {
                        l.truncate(i);
                    }
                }
            }
            // `text #r12"` -> `text"`
            let mut cleaned = String::new();
            let mut rest = l.as_str();
            while let Some(i) = rest.find(" #") {
                let tail = &rest[i + 2..];
                let n = tail
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
                    .count();
                let tag = &tail[..n];
                let ok = matches!(tag.chars().next(), Some('r') | Some('n'))
                    && tail[n..].starts_with('"');
                cleaned.push_str(&rest[..i]);
                if ok {
                    rest = &tail[n..];
                } else {
                    cleaned.push_str(" #");
                    rest = tail;
                }
            }
            cleaned.push_str(rest);
            out.push_str(&cleaned);
            out.push('\n');
        }
        out
    }
    use super::*;
    use patronus_config::defaults::{ensure_defaults, Bootstrap};

    #[test]
    fn mgmt_network_takes_anti_lockout_and_closes_the_rest() {
        let mut roles: Roles = BTreeMap::new();
        roles.insert("lan".into(), vec!["eth1".into()]);
        roles.insert("wan".into(), vec!["eth0".into()]);
        // no mgmt role: LAN carries anti-lockout, nothing extra is dropped
        assert_eq!(
            resolve_iface(&Some("@mgmt".into()), &roles),
            Some(vec![Some("eth1".into())])
        );
        assert!(mgmt_only_rules(&roles, true, 22, &[443, 80]).is_empty());
        roles.insert("mgmt".into(), vec!["bond0.20".into()]);
        assert_eq!(
            resolve_iface(&Some("@mgmt".into()), &roles),
            Some(vec![Some("bond0.20".into())])
        );
        let r = mgmt_only_rules(&roles, true, 2222, &[443, 80, 443]);
        assert_eq!(
            r,
            vec!["add rule inet patronus input iifname != { \"bond0.20\" } tcp dport { 2222, 443, 80 } counter drop comment \"Management network only: SSH and web UI\"".to_string()]
        );
        assert!(mgmt_only_rules(&roles, false, 22, &[443]).is_empty());
    }

    async fn seeded(wan: &[&str], lan: &[&str]) -> ConfigStore {
        let s = ConfigStore::open_in_memory().await.unwrap();
        let b = Bootstrap {
            wan: wan.iter().map(|s| s.to_string()).collect(),
            lan: lan.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        };
        let existing: Vec<String> = wan.iter().chain(lan).map(|s| s.to_string()).collect();
        ensure_defaults(&s, Some(&b), &existing).await.unwrap();
        s
    }

    /// Router tier: management from the upstream LAN is a stored system rule, so every render
    /// (any firewall apply, and a web restart, which renders the stored rules again) keeps it
    /// with the ports in force now; lockdown keeps it too.
    #[tokio::test]
    async fn upstream_management_rules_survive_every_render_and_follow_ports() {
        let s = seeded(&["wl5-sta", "wl24-sta"], &["br-lan"]).await;
        let spec =
            patronus_config::ManagementSpec::parse(Some("192.0.2.0/24"), Some("wl5-sta wl24-sta"));
        patronus_config::ensure_management(&s, &spec).await.unwrap();
        for round in 0..3 {
            // each round = one more apply / one more process start over the same store
            patronus_config::ensure_management(&s, &spec).await.unwrap();
            let script = FirewallApplier
                .render_script(&s, false)
                .await
                .unwrap()
                .script;
            for ifc in ["wl5-sta", "wl24-sta"] {
                let line = script
                    .lines()
                    .find(|l| l.contains(&format!("Upstream management via {ifc}")))
                    .unwrap_or_else(|| panic!("round {round}: rule for {ifc} missing:\n{script}"));
                assert!(
                    line.contains("192.0.2.0/24") && line.contains(ifc),
                    "{line}"
                );
                assert!(
                    line.contains("22") && line.contains("443") && line.contains("80"),
                    "{line}"
                );
            }
            assert_eq!(
                script.matches("Upstream management via").count(),
                2,
                "no duplicates"
            );
            if round == 1 {
                s.save_system_config(patronus_config::defaults::SSH_PORT_KEY, "2222")
                    .await
                    .unwrap();
            }
        }
        let script = FirewallApplier
            .render_script(&s, false)
            .await
            .unwrap()
            .script;
        let line = script
            .lines()
            .find(|l| l.contains("Upstream management via wl5-sta"))
            .unwrap();
        let toks: Vec<&str> = line.split(|c: char| !c.is_ascii_digit()).collect();
        assert!(toks.contains(&"2222") && !toks.contains(&"22"), "{line}");
        let lock = FirewallApplier.render_lockdown(&s).await;
        assert!(
            lock.contains("Upstream management via wl24-sta") && lock.contains("192.0.2.0/24"),
            "{lock}"
        );
    }

    #[tokio::test]
    async fn alias_resources_from_a_repository_are_upserted_kept_and_deleted() {
        use patronus_config::ConfigParser;
        let s = seeded(&["eth0"], &["eth1"]).await;
        let docs = ConfigParser::parse_yaml(
            "- apiVersion: patronus.firewall/v1\n  kind: Alias\n  metadata: { name: office }\n  spec: { type: host, entries: [192.0.2.1, 10.0.0.0/8], description: HQ }\n\
             - apiVersion: patronus.firewall/v1\n  kind: Alias\n  metadata: { name: cn }\n  spec: { type: geoip, entries: [cn, ru], max_entries: 5000 }\n\
             - apiVersion: patronus.firewall/v1\n  kind: Alias\n  metadata: { name: bad }\n  spec: { type: urltable, url: \"https://lists.example.test/bad.txt\", refresh_secs: 3600 }\n\
             - apiVersion: patronus.firewall/v1\n  kind: Alias\n  metadata: { name: ti_lab }\n  spec: { type: host, source: { kind: threat, url: \"https://lists.example.test/drop.txt\", direction: out } }\n",
        )
        .unwrap();
        assert_eq!(docs.len(), 4);
        for d in &docs {
            FirewallApplier.upsert_resource(&s, d).await.unwrap();
        }
        let all = crate::aliases::load_aliases(&s).await.unwrap();
        let get = |n: &str| all.iter().find(|a| a.name == n).unwrap().clone();
        assert_eq!(get("office").entries, vec!["192.0.2.1", "10.0.0.0/8"]);
        assert_eq!(get("office").description.as_deref(), Some("HQ"));
        let cn = get("cn").source.unwrap();
        assert_eq!(
            (cn.kind.as_str(), cn.countries.clone(), cn.max_entries),
            ("geoip", vec!["CN".to_string(), "RU".to_string()], 5000)
        );
        let bad = get("bad").source.unwrap();
        assert_eq!(
            (bad.kind.as_str(), bad.url.as_deref(), bad.refresh_secs),
            ("url", Some("https://lists.example.test/bad.txt"), 3600)
        );
        let ti = get("ti_lab").source.unwrap();
        assert_eq!((ti.kind.as_str(), ti.direction.as_str()), ("threat", "out"));
        // an update of a self-filling alias keeps what it fetched
        sqlx::query(
            "UPDATE firewall_aliases SET entries = '[\"198.51.100.0/24\"]' WHERE name = 'bad'",
        )
        .execute(s.pool().unwrap())
        .await
        .unwrap();
        FirewallApplier.upsert_resource(&s, &docs[2]).await.unwrap();
        assert_eq!(
            crate::aliases::get_alias(&s, "bad")
                .await
                .unwrap()
                .unwrap()
                .entries,
            vec!["198.51.100.0/24"]
        );
        // the rendered ruleset has the sets
        let r = FirewallApplier
            .render_script(&s, false)
            .await
            .unwrap()
            .script;
        assert!(
            r.contains("alias_office_v4")
                && r.contains("alias_cn_v6")
                && r.contains("alias_bad_v4"),
            "{r}"
        );
        // bad specs are refused
        let mut d = docs[0].clone();
        d.spec = patronus_config::ResourceSpec::Generic(
            serde_json::json!({ "type": "urltable", "url": "file:///etc/passwd" }),
        );
        assert!(FirewallApplier.upsert_resource(&s, &d).await.is_err());
        d.spec = patronus_config::ResourceSpec::Generic(
            serde_json::json!({ "type": "host", "entries": ["not an ip"] }),
        );
        assert!(FirewallApplier.upsert_resource(&s, &d).await.is_err());
        // deleting (twice is fine); an alias in use is kept
        let mut r1 = FirewallRule::new("r".into(), ChainType::Forward, FirewallAction::Drop);
        r1.source = Some("$office".into());
        let id = s.save_firewall_rule(&r1).await.unwrap();
        assert!(FirewallApplier
            .delete_resource(&s, &ResourceKind::Alias, "office")
            .await
            .is_err());
        s.delete_firewall_rule(id as u64).await.unwrap();
        for n in ["office", "cn", "bad", "ti_lab", "ti_lab"] {
            FirewallApplier
                .delete_resource(&s, &ResourceKind::Alias, n)
                .await
                .unwrap();
        }
        assert!(crate::aliases::load_aliases(&s).await.unwrap().is_empty());
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM firewall_alias_sources")
            .fetch_one(s.pool().unwrap())
            .await
            .unwrap();
        assert_eq!(n, 0);
    }

    /// A threat feed alias (`ti_<id>`) holding `entries`, as GitOps declares
    /// it and a refresh fills it.
    async fn threat_feed(s: &ConfigStore, id: &str, direction: &str, entries: &str) {
        use patronus_config::ConfigParser;
        let docs = ConfigParser::parse_yaml(&format!(
            "- apiVersion: patronus.firewall/v1\n  kind: Alias\n  metadata: {{ name: ti_{id} }}\n  spec: {{ type: host, source: {{ kind: threat, url: \"https://lists.example.test/{id}.txt\", direction: {direction} }} }}\n"
        ))
        .unwrap();
        FirewallApplier.upsert_resource(s, &docs[0]).await.unwrap();
        sqlx::query("UPDATE firewall_aliases SET entries = ? WHERE name = ?")
            .bind(entries)
            .bind(format!("ti_{id}"))
            .execute(s.pool().unwrap())
            .await
            .unwrap();
    }

    /// The N in the report line "F filter rule(s), ...".
    fn filter_count(r: &Rendered) -> usize {
        let line = r
            .report
            .applied
            .iter()
            .find(|l| l.contains("filter rule(s)"))
            .expect("summary line");
        line.split(" filter rule(s)")
            .next()
            .and_then(|t| t.trim().parse().ok())
            .unwrap_or_else(|| panic!("unparseable summary {line:?}"))
    }

    /// A user rule that blocks ping must see the echo request: the ICMP the network
    /// needs (errors, neighbour/router discovery, MLD) is accepted before user rules,
    /// echo-request is accepted by default only AFTER them (and before the
    /// default-policy counter), in the normal and the lockdown ruleset.
    #[tokio::test]
    async fn a_user_rule_sees_echo_request_before_the_default_accept() {
        let s = seeded(&["eth0"], &["eth1"]).await;
        let mut user =
            FirewallRule::new("blockping".into(), ChainType::Input, FirewallAction::Drop);
        user.interface_in = Some("@lan".into());
        user.protocol = Some(Protocol::Icmp);
        user.comment = Some("user-block-ping-marker".into());
        s.save_firewall_rule(&user).await.unwrap();
        let sc = flat(
            &FirewallApplier
                .render_script(&s, false)
                .await
                .unwrap()
                .script,
        );
        let pos = |needle: &str| {
            sc.find(needle)
                .unwrap_or_else(|| panic!("missing {needle:?} in:\n{sc}"))
        };
        let errors4 =
            pos("icmp type { destination-unreachable, time-exceeded, parameter-problem }");
        let errors6 = pos("icmpv6 type { destination-unreachable, packet-too-big");
        let mine = pos("user-block-ping-marker");
        let echo4 = pos("input ip protocol icmp icmp type echo-request accept");
        let echo6 = pos("input ip6 nexthdr icmpv6 icmpv6 type echo-request accept");
        let default_counter = pos("Default policy #d-input");
        assert!(errors4 < mine && errors6 < mine, "network ICMP stays first");
        assert!(
            mine < echo4 && mine < echo6,
            "user rule decides echo first:\n{sc}"
        );
        assert!(echo4 < default_counter && echo6 < default_counter);
        // no blanket ICMP accept ahead of the user's rules any more
        assert!(!sc.contains("input ip protocol icmp accept"), "{sc}");
        assert!(!sc.contains("input ip6 nexthdr icmpv6 accept"), "{sc}");
        // lockdown (no user rules): ping still answers
        let l = FirewallApplier
            .render_script(&s, true)
            .await
            .unwrap()
            .script;
        assert!(l.contains("icmp type echo-request accept"), "{l}");
        assert!(l.contains("icmpv6 type echo-request accept"), "{l}");
        assert!(!l.contains("user-block-ping-marker"));
    }

    /// Threat-feed drops go once, right after the system (anti-lockout) rules
    /// and ahead of every rule the user wrote, and are counted as filter rules.
    #[tokio::test]
    async fn threat_feed_rules_follow_the_system_rules_once_and_are_counted() {
        let s = seeded(&["eth0"], &["eth1"]).await;
        let mut user = FirewallRule::new("mine".into(), ChainType::Forward, FirewallAction::Drop);
        user.comment = Some("user-rule-marker".into());
        s.save_firewall_rule(&user).await.unwrap();
        let plain = FirewallApplier.render_script(&s, false).await.unwrap();
        assert!(
            !flat(&plain.script).contains("ti_check"),
            "{}",
            plain.script
        );

        threat_feed(&s, "lab", "in", r#"["198.51.100.0/24"]"#).await;
        let r = FirewallApplier.render_script(&s, false).await.unwrap();
        let sc = &flat(&r.script);
        let aliases = load_aliases(&s).await.unwrap();
        let rules = crate::feeds::threat_rules(&aliases);
        assert!(rules.len() > 2, "{rules:?}");
        // once: one chain, one jump per base chain, one drop per family
        assert_eq!(
            sc.matches("add chain inet patronus ti_check").count(),
            1,
            "{sc}"
        );
        assert_eq!(
            sc.matches("add rule inet patronus input jump ti_check")
                .count(),
            1,
            "{sc}"
        );
        assert_eq!(
            sc.matches("ti_check ip saddr @alias_ti_lab_v4 counter drop")
                .count(),
            1,
            "{sc}"
        );
        // after the anti-lockout rule, before the user's rule
        let anti = sc.find("Anti-lockout").expect("anti-lockout rule");
        let jump = sc
            .find("add rule inet patronus input jump ti_check")
            .unwrap();
        let mine = sc.find("user-rule-marker").expect("user rule");
        assert!(
            anti < jump && jump < mine,
            "anti {anti} jump {jump} user {mine}\n{sc}"
        );
        // the threat rules count as filter rules, line for line
        assert!(filter_count(&plain) > 0, "{:?}", plain.report);
        assert_eq!(
            filter_count(&r),
            filter_count(&plain) + rules.len(),
            "{:?}",
            r.report
        );
        // lockdown keeps only system rules: no threat rules
        let l = FirewallApplier.render_script(&s, true).await.unwrap();
        assert!(!flat(&l.script).contains("ti_check"), "{}", l.script);
    }

    /// The management-network drop is one filter rule in the report count, both
    /// when user rules follow the system rules and when only system rules exist.
    #[tokio::test]
    async fn mgmt_drop_is_counted_as_one_filter_rule() {
        for only_system in [false, true] {
            let s = ConfigStore::open_in_memory().await.unwrap();
            let b = Bootstrap {
                wan: vec!["eth0".into()],
                lan: vec!["eth1".into()],
                mgmt: vec!["eth2".into()],
                ..Default::default()
            };
            let existing: Vec<String> = ["eth0", "eth1", "eth2"].map(String::from).to_vec();
            ensure_defaults(&s, Some(&b), &existing).await.unwrap();
            if only_system {
                for (r, o) in s.load_firewall_rules_with_origin().await.unwrap() {
                    if o != RuleOrigin::System {
                        s.delete_firewall_rule(r.id.unwrap()).await.unwrap();
                    }
                }
            } else {
                let user =
                    FirewallRule::new("mine".into(), ChainType::Forward, FirewallAction::Drop);
                s.save_firewall_rule(&user).await.unwrap();
            }
            let on = FirewallApplier.render_script(&s, false).await.unwrap();
            assert!(
                flat(&on.script).contains("Management network only"),
                "{}",
                on.script
            );
            s.save_system_config(patronus_config::defaults::MGMT_ONLY_KEY, "0")
                .await
                .unwrap();
            let off = FirewallApplier.render_script(&s, false).await.unwrap();
            assert!(
                !flat(&off.script).contains("Management network only"),
                "{}",
                off.script
            );
            assert_eq!(
                filter_count(&on),
                filter_count(&off) + 1,
                "only_system={only_system}: {:?} vs {:?}",
                on.report,
                off.report
            );
        }
    }

    /// With nothing but system rules stored, the threat rules still land (at
    /// the end of the filter section), once.
    #[tokio::test]
    async fn threat_feed_rules_land_when_only_system_rules_exist() {
        let s = seeded(&["eth0"], &["eth1"]).await;
        for (r, o) in s.load_firewall_rules_with_origin().await.unwrap() {
            if o != RuleOrigin::System {
                s.delete_firewall_rule(r.id.unwrap()).await.unwrap();
            }
        }
        assert!(s
            .load_firewall_rules_with_origin()
            .await
            .unwrap()
            .iter()
            .all(|(_, o)| *o == RuleOrigin::System));
        let before = FirewallApplier.render_script(&s, false).await.unwrap();
        threat_feed(&s, "solo", "both", r#"["203.0.113.7"]"#).await;
        let r = FirewallApplier.render_script(&s, false).await.unwrap();
        let rules = crate::feeds::threat_rules(&load_aliases(&s).await.unwrap());
        assert_eq!(
            r.script.matches("add chain inet patronus ti_check").count(),
            1,
            "{}",
            r.script
        );
        assert!(
            flat(&r.script).contains("ti_check ip daddr @alias_ti_solo_v4 counter drop"),
            "{}",
            r.script
        );
        assert!(filter_count(&before) > 0, "{:?}", before.report);
        assert_eq!(filter_count(&r), filter_count(&before) + rules.len());
    }

    /// Every rule with an id counts its packets and carries its id at the end of
    /// the comment; the default policy has counters of its own.
    #[tokio::test]
    async fn hit_counters_and_tags_render() {
        let s = seeded(&["eth0"], &["eth1"]).await;
        let r = FirewallApplier.render_script(&s, false).await.unwrap();
        let tagged: Vec<&str> = r
            .script
            .lines()
            .filter(|l| l.contains(" #r") && l.starts_with("add rule inet patronus forward"))
            .collect();
        assert!(!tagged.is_empty(), "{}", r.script);
        for l in &tagged {
            assert!(l.contains(" counter "), "{l}");
            assert!(l.ends_with('"'), "{l}");
            assert!(
                l.find(" counter ").unwrap() < l.rfind(" comment ").unwrap(),
                "{l}"
            );
        }
        for chain in ["input", "forward"] {
            assert!(
                flat(&r.script).contains(&format!(
                    "add rule inet patronus {chain} counter comment \"Default policy #d-{chain}\""
                )),
                "{}",
                r.script
            );
        }
        // lockdown has neither
        let lock = FirewallApplier.render_script(&s, true).await.unwrap();
        assert!(!lock.script.contains("#d-"), "{}", lock.script);
    }

    /// `firewall.log_default_deny` adds the rate-limited default-drop logging
    /// (input + forward) last of all, and never in lockdown.
    #[tokio::test]
    async fn default_deny_logging_follows_its_setting_and_never_runs_in_lockdown() {
        let s = seeded(&["eth0"], &["eth1"]).await;
        let log = |r: &Rendered| {
            r.script
                .lines()
                .filter(|l| l.contains("patronus[default] drop: "))
                .map(|l| l.to_string())
                .collect::<Vec<_>>()
        };
        let off = FirewallApplier.render_script(&s, false).await.unwrap();
        assert_eq!(log(&off).len(), 2, "unset: blocks are logged by default");
        s.save_system_config(crate::feeds::CFG_LOG_DEFAULT_DENY, "0")
            .await
            .unwrap();
        let zero = FirewallApplier.render_script(&s, false).await.unwrap();
        assert!(log(&zero).is_empty(), "0: no logging");
        // the policy counters stay (hits for the default rows)
        assert!(flat(&zero.script).contains("counter comment \"Default policy #d-input\""));
        s.save_system_config(crate::feeds::CFG_LOG_DEFAULT_DENY, "1")
            .await
            .unwrap();
        let on = FirewallApplier.render_script(&s, false).await.unwrap();
        let lines = log(&on);
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(
            lines[0].starts_with(
                "add rule inet patronus input limit rate 5/second burst 20 packets log prefix"
            ),
            "{}",
            lines[0]
        );
        assert!(
            lines[1].starts_with(
                "add rule inet patronus forward limit rate 5/second burst 20 packets log prefix"
            ),
            "{}",
            lines[1]
        );
        assert!(lines.iter().all(|l| l.ends_with("group 7")), "{lines:?}");
        assert!(
            on.report
                .applied
                .iter()
                .any(|l| l == "default-deny logging on"),
            "{:?}",
            on.report
        );
        assert!(!zero
            .report
            .applied
            .iter()
            .any(|l| l.contains("default-deny")));
        // last of all: after every other rule line
        let lines_all: Vec<&str> = on.script.lines().collect();
        let last_rule = lines_all
            .iter()
            .rposition(|l| {
                l.starts_with("add rule") && !l.contains("patronus[default]") && !l.contains("#d-")
            })
            .unwrap();
        let first_log = on
            .script
            .lines()
            .position(|l| l.contains("patronus[default] drop: "))
            .unwrap();
        assert!(first_log > last_rule, "{}", on.script);
        // lockdown never logs, whatever the setting
        let lock = FirewallApplier.render_script(&s, true).await.unwrap();
        assert!(log(&lock).is_empty(), "{}", lock.script);
        assert!(!lock
            .report
            .applied
            .iter()
            .any(|l| l.contains("default-deny")));
    }

    /// A GitOps `kind: Alias` without `type` is a host alias, and `url`,
    /// `refresh_secs` or `max_entries` alone each make it a self-filling one.
    #[tokio::test]
    async fn alias_resource_defaults_to_host_and_each_source_knob_alone_counts() {
        use patronus_config::ConfigParser;
        let s = seeded(&["eth0"], &["eth1"]).await;
        let up = |yaml: String| {
            let s = &s;
            async move {
                let docs = ConfigParser::parse_yaml(&yaml).unwrap();
                FirewallApplier.upsert_resource(s, &docs[0]).await.unwrap();
            }
        };
        let doc = |name: &str, spec: &str| {
            format!("- apiVersion: patronus.firewall/v1\n  kind: Alias\n  metadata: {{ name: {name} }}\n  spec: {{ {spec} }}\n")
        };
        up(doc("plain", "entries: [192.0.2.9]")).await;
        let a = crate::aliases::get_alias(&s, "plain")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (a.kind, a.entries.clone(), a.source.is_none()),
            (
                crate::nftables::AliasKind::Host,
                vec!["192.0.2.9".to_string()],
                true
            )
        );
        let u = "https://lists.example.test/u.txt";
        // url alone
        up(doc("u_only", &format!("type: urltable, url: \"{u}\""))).await;
        let a = crate::aliases::get_alias(&s, "u_only")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(a.source.unwrap().url.as_deref(), Some(u));
        // refresh_secs alone (the URL comes from entries)
        up(doc(
            "r_only",
            &format!("type: urltable, entries: [\"{u}\"], refresh_secs: 600"),
        ))
        .await;
        let x = crate::aliases::get_alias(&s, "r_only")
            .await
            .unwrap()
            .unwrap()
            .source
            .unwrap();
        assert_eq!((x.url.as_deref(), x.refresh_secs), (Some(u), 600));
        // max_entries alone
        up(doc(
            "m_only",
            &format!("type: urltable, entries: [\"{u}\"], max_entries: 77"),
        ))
        .await;
        let x = crate::aliases::get_alias(&s, "m_only")
            .await
            .unwrap()
            .unwrap()
            .source
            .unwrap();
        assert_eq!((x.url.as_deref(), x.max_entries), (Some(u), 77));
    }

    /// L3: the anti-lockout rule keeps the web UI port and swaps tcp/22 for
    /// `ssh.port`, in the normal ruleset and in lockdown.
    #[tokio::test]
    async fn anti_lockout_follows_ssh_port() {
        let s = seeded(&["eth0"], &["eth1"]).await;
        s.save_system_config("ssh.port", "2222").await.unwrap();
        let r = FirewallApplier.render_script(&s, false).await.unwrap();
        assert!(
            flat(&r.script).contains(
                "add rule inet patronus input iifname \"eth1\" tcp dport {2222,443,80} accept"
            ),
            "{}",
            r.script
        );
        assert!(!flat(&r.script).contains("{22,"));
        let l = FirewallApplier.render_lockdown(&s).await;
        assert!(l.contains("tcp dport {2222,443,80} accept"), "{l}");
        s.save_system_config("ssh.port", "").await.unwrap();
        let r = FirewallApplier.render_script(&s, false).await.unwrap();
        assert!(flat(&r.script).contains("tcp dport {22,443,80} accept"));
    }

    #[tokio::test]
    async fn hardening_defaults_clamp_mss_on_wan_only() {
        let s = seeded(&["eth0"], &["eth1"]).await;
        let sc = flat(
            &FirewallApplier
                .render_script(&s, false)
                .await
                .unwrap()
                .script,
        );
        assert!(
            sc.contains("add chain inet patronus mss_clamp { type filter hook forward priority mangle; policy accept; }"),
            "{sc}"
        );
        assert!(
            sc.contains("add rule inet patronus mss_clamp oifname \"eth0\" tcp flags syn tcp option maxseg size set rt mtu"),
            "{sc}"
        );
        assert!(
            sc.contains("mss_clamp iifname \"eth0\" tcp flags syn"),
            "{sc}"
        );
        for off in ["reject with", "SYN flood", "raw_prerouting"] {
            assert!(!sc.contains(off), "{off} must be off by default:\n{sc}");
        }
        // empty list turns clamping off
        s.save_system_config("firewall.mss_clamp", "")
            .await
            .unwrap();
        let sc = flat(
            &FirewallApplier
                .render_script(&s, false)
                .await
                .unwrap()
                .script,
        );
        assert!(!sc.contains("mss_clamp"), "{sc}");
        // explicit interfaces: role and device
        s.save_system_config("firewall.mss_clamp", "@lan, ppp0")
            .await
            .unwrap();
        let sc = flat(
            &FirewallApplier
                .render_script(&s, false)
                .await
                .unwrap()
                .script,
        );
        assert!(
            sc.contains("mss_clamp oifname { \"eth1\", \"ppp0\" } tcp flags syn"),
            "{sc}"
        );
        // a bad entry is an error, not a silently dropped clamp
        s.save_system_config("firewall.mss_clamp", "@wan; flush ruleset")
            .await
            .unwrap();
        assert!(FirewallApplier.render_script(&s, false).await.is_err());
    }

    #[tokio::test]
    async fn inbound_reject_synflood_and_ip_options_render() {
        let s = seeded(&["eth0"], &["eth1"]).await;
        s.save_system_config("firewall.inbound_action", "reject")
            .await
            .unwrap();
        s.save_system_config("firewall.synflood_protect", "1")
            .await
            .unwrap();
        s.save_system_config("firewall.drop_ipv4_options", "1")
            .await
            .unwrap();
        s.save_system_config("firewall.synflood_rate", "30")
            .await
            .unwrap();
        s.save_system_config("firewall.synflood_burst", "70")
            .await
            .unwrap();
        let r = FirewallApplier.render_script(&s, false).await.unwrap();
        let sc = &flat(&r.script);
        let pos = |needle: &str| {
            sc.find(needle)
                .unwrap_or_else(|| panic!("{needle} in\n{sc}"))
        };
        // synflood sits before the accept rules, reject after everything
        let syn = pos("add rule inet patronus input iifname \"eth0\" tcp flags & (fin | syn | rst | ack) == syn limit rate over 30/second burst 70 packets counter drop");
        // after the stateful base rules (only NEW SYNs reach it), before any accept by interface
        assert!(syn < pos("Anti-lockout"), "{sc}");
        pos("add rule inet patronus forward iifname \"eth0\" tcp flags & (fin | syn | rst | ack) == syn limit rate over 30/second");
        let rej = pos(
            "add rule inet patronus input iifname \"eth0\" meta l4proto tcp reject with tcp reset",
        );
        assert!(
            rej > pos("add rule inet patronus input iifname \"eth1\" tcp dport"),
            "{sc}"
        );
        pos("add rule inet patronus input iifname \"eth0\" meta l4proto udp reject with icmpx type port-unreachable");
        pos("add rule inet patronus forward iifname \"eth0\" reject with icmpx type admin-prohibited");
        pos("add chain inet patronus raw_prerouting { type filter hook prerouting priority raw; policy accept; }");
        pos("add rule inet patronus raw_prerouting ip hdrlength > 5 meta l4proto tcp counter drop");
        assert!(
            !sc.contains("iifname \"eth1\" meta l4proto tcp reject"),
            "LAN is never rejected:\n{sc}"
        );
        // lockdown ignores all of it
        let l = FirewallApplier
            .render_script(&s, true)
            .await
            .unwrap()
            .script;
        assert!(
            !l.contains("reject with") && !l.contains("SYN flood") && !l.contains("mss_clamp"),
            "{l}"
        );
        // no WAN: warning instead of a broken rule
        let n = seeded(&[], &["eth1"]).await;
        n.save_system_config("firewall.inbound_action", "reject")
            .await
            .unwrap();
        n.save_system_config("firewall.synflood_protect", "1")
            .await
            .unwrap();
        let r = FirewallApplier.render_script(&n, false).await.unwrap();
        assert!(
            r.report.warnings.iter().any(|w| w.contains("reject")),
            "{:?}",
            r.report.warnings
        );
        assert!(r.report.warnings.iter().any(|w| w.contains("SYN flood")));
    }

    #[tokio::test]
    async fn default_ruleset_renders_safe_router_policy() {
        let s = seeded(&["eth0"], &["eth1"]).await;
        let r = FirewallApplier.render_script(&s, false).await.unwrap();
        let sc = &flat(&r.script);
        assert!(
            sc.starts_with("add table inet patronus\ndelete table inet patronus\n"),
            "{sc}"
        );
        assert!(sc.contains("policy drop"), "{sc}");
        // anti-lockout on LAN only, never on WAN
        assert!(
            sc.contains(
                "add rule inet patronus input iifname \"eth1\" tcp dport {22,443,80} accept"
            ),
            "{sc}"
        );
        assert!(
            !sc.contains("iifname \"eth0\" tcp dport {22,443,80}"),
            "{sc}"
        );
        assert!(
            sc.contains("add rule inet patronus forward iifname \"eth1\" accept"),
            "{sc}"
        );
        assert!(
            sc.contains(
                "add rule inet patronus postrouting meta nfproto ipv4 oifname \"eth0\" masquerade"
            ),
            "{sc}"
        );
        // nothing accepts traffic arriving on the WAN (the default MSS clamp only rewrites SYNs)
        assert!(
            !sc.lines()
                .any(|l| l.contains("iifname \"eth0\"") && !l.contains("inet patronus mss_clamp ")),
            "{sc}"
        );
        assert!(r.report.warnings.is_empty(), "{:?}", r.report.warnings);
    }

    #[tokio::test]
    async fn single_nic_box_keeps_anti_lockout_on_wan_and_skips_lan_rules() {
        let s = seeded(&["eth0"], &[]).await;
        let r = FirewallApplier.render_script(&s, false).await.unwrap();
        assert!(
            flat(&r.script).contains("input iifname \"eth0\" tcp dport {22,443,80} accept"),
            "{}",
            r.script
        );
        assert!(
            !flat(&r.script).contains("forward iifname"),
            "LAN rules must be skipped, not widened"
        );
        assert_eq!(r.report.warnings.len(), 2, "{:?}", r.report.warnings);
    }

    #[tokio::test]
    async fn unassigned_box_is_manageable_but_forwards_nothing() {
        let s = seeded(&[], &[]).await;
        let r = FirewallApplier.render_script(&s, false).await.unwrap();
        assert!(
            flat(&r.script).contains("add rule inet patronus input tcp dport {22,443,80} accept"),
            "{}",
            r.script
        );
        assert!(!flat(&r.script).contains("masquerade"));
        assert!(!flat(&r.script).contains("forward iifname"));
    }

    /// The WAN source guard is rendered in the normal ruleset (with its report line)
    /// and never in lockdown, which keeps only anti-lockout access.
    #[tokio::test]
    async fn wan_guard_renders_in_the_normal_ruleset_and_never_in_lockdown() {
        let s = seeded(&["eth0"], &["eth1"]).await;
        crate::wanguard::save(
            &s,
            crate::wanguard::WanGuard {
                block_private: true,
                block_bogons: false,
            },
        )
        .await
        .unwrap();
        let r = FirewallApplier.render_script(&s, false).await.unwrap();
        assert!(
            flat(&r.script).contains("add chain inet patronus wan_guard"),
            "{}",
            r.script
        );
        assert!(flat(&r.script).contains("jump wan_guard"));
        assert!(
            r.report
                .applied
                .iter()
                .any(|a| a.contains("WAN guard on eth0: private")),
            "{:?}",
            r.report.applied
        );
        let l = FirewallApplier.render_script(&s, true).await.unwrap();
        assert!(!flat(&l.script).contains("wan_guard"), "{}", l.script);
        assert!(!l.report.applied.iter().any(|a| a.contains("WAN guard")));
    }

    #[tokio::test]
    async fn multiple_lan_interfaces_expand_and_lockdown_keeps_only_system_rules() {
        let s = seeded(&["eth0"], &["eth1", "eth2"]).await;
        let mut u = FirewallRule::new("user-drop".into(), ChainType::Forward, FirewallAction::Drop);
        u.interface_in = Some("@lan".into());
        u.destination = Some("10.9.9.9".into());
        s.save_firewall_rule(&u).await.unwrap();
        let r = FirewallApplier.render_script(&s, false).await.unwrap();
        assert!(flat(&r.script).contains("forward iifname \"eth1\" accept"));
        assert!(flat(&r.script).contains("forward iifname \"eth2\" accept"));
        assert!(flat(&r.script).contains("iifname \"eth2\" ip daddr 10.9.9.9 drop"));
        let l = FirewallApplier.render_script(&s, true).await.unwrap();
        assert!(flat(&l.script).contains("tcp dport {22,443,80} accept"));
        assert!(!flat(&l.script).contains("masquerade") && !flat(&l.script).contains("10.9.9.9"));
    }

    /// Device segmentation rides in the same atomic transaction as the main
    /// table, but never in lockdown (which keeps only anti-lockout access):
    /// an upgraded store with the feature off still renders the teardown of
    /// its own table, so a stale `patronus_seg` table cannot outlive a re-apply.
    #[tokio::test]
    async fn segmentation_table_is_in_the_normal_script_and_never_in_lockdown() {
        let s = seeded(&["eth0"], &["eth1"]).await;
        let r = FirewallApplier.render_script(&s, false).await.unwrap();
        assert!(
            flat(&r.script).contains("delete table inet patronus_seg"),
            "{}",
            r.script
        );
        let l = FirewallApplier.render_script(&s, true).await.unwrap();
        assert!(!flat(&l.script).contains("patronus_seg"), "{}", l.script);
    }

    #[tokio::test]
    async fn unrenderable_drop_rule_aborts_but_bad_accept_is_skipped() {
        let s = seeded(&["eth0"], &["eth1"]).await;
        let mut bad = FirewallRule::new(
            "bad-accept".into(),
            ChainType::Input,
            FirewallAction::Accept,
        );
        bad.source = Some("not an address".into());
        s.save_firewall_rule(&bad).await.unwrap();
        let r = FirewallApplier.render_script(&s, false).await.unwrap();
        assert!(r.report.warnings.iter().any(|w| w.contains("bad-accept")));
        let mut bad = FirewallRule::new("bad-drop".into(), ChainType::Input, FirewallAction::Drop);
        bad.source = Some("not an address".into());
        s.save_firewall_rule(&bad).await.unwrap();
        assert!(FirewallApplier.render_script(&s, false).await.is_err());
    }

    /// The lockdown ruleset must not depend on the stored rules: a damaged
    /// row used to fail the lockdown render too, leaving a booted box with
    /// no ruleset and forwarding on.
    #[tokio::test]
    async fn a_misassigned_port_never_gets_management_access_in_the_lockdown() {
        let s = seeded(&["eth0"], &["eth1"]).await;
        let ex: std::collections::BTreeSet<String> = ["eth1".to_string()].into();
        let l = FirewallApplier.render_lockdown_except(&s, Some(&ex)).await;
        assert!(l.contains("policy drop"), "{l}");
        assert!(!l.contains("tcp dport"), "no anti-lockout anywhere: {l}");
        let none: std::collections::BTreeSet<String> = Default::default();
        let l = FirewallApplier
            .render_lockdown_except(&s, Some(&none))
            .await;
        assert!(l.contains("iifname \"eth1\" tcp dport"), "{l}");
        assert!(!l.contains("eth0\" tcp dport"), "{l}");
        // no roles at all: the plain lockdown widens to any interface, the identity one does not
        let bare = ConfigStore::open_in_memory().await.unwrap();
        let l = FirewallApplier
            .render_lockdown_except(&bare, Some(&none))
            .await;
        assert!(!l.contains("tcp dport"), "{l}");
    }

    #[tokio::test]
    async fn lockdown_renders_even_when_stored_rules_are_unreadable() {
        let s = seeded(&["eth0"], &["eth1"]).await;
        sqlx::query("UPDATE firewall_rules SET dport = 'garbage'")
            .execute(s.pool().unwrap())
            .await
            .unwrap();
        assert!(FirewallApplier.render_script(&s, false).await.is_err());
        assert!(FirewallApplier.render_script(&s, true).await.is_err());
        let l = FirewallApplier.render_lockdown(&s).await;
        assert!(
            l.starts_with("add table inet patronus\ndelete table inet patronus\n"),
            "{l}"
        );
        assert!(
            l.contains(
                "chain inet patronus forward { type filter hook forward priority 0; policy drop; }"
            ),
            "{l}"
        );
        assert!(
            l.contains(
                "add rule inet patronus input iifname \"eth1\" tcp dport {22,443,80} accept"
            ),
            "{l}"
        );
        assert!(!l.contains("eth0\" tcp dport"), "never on WAN: {l}");
        assert!(
            !l.contains("masquerade") && !l.contains("forward iifname"),
            "{l}"
        );

        // roles unreadable too: anti-lockout on any interface, still nothing forwarded
        sqlx::query("DROP TABLE interfaces")
            .execute(s.pool().unwrap())
            .await
            .unwrap();
        let l = FirewallApplier.render_lockdown(&s).await;
        assert!(
            l.contains("add rule inet patronus input tcp dport {22,443,80} accept"),
            "{l}"
        );
        assert!(
            !l.contains("forward iifname") && !l.contains("masquerade"),
            "{l}"
        );
    }

    /// SY-038: the IPv6 allow setting reaches the normal and the lockdown ruleset; on removes the table again.
    #[tokio::test]
    async fn ipv6_allow_setting_renders_its_own_table_in_both_rulesets() {
        let s = seeded(&["eth0"], &["eth1"]).await;
        let on = FirewallApplier.render_script(&s, false).await.unwrap();
        assert!(!on.script.contains("hook input priority -30"));
        assert!(on.script.contains("delete table inet patronus_v6"));
        s.save_system_config(patronus_config::defaults::IPV6_ALLOW_KEY, "false")
            .await
            .unwrap();
        let off = FirewallApplier.render_script(&s, false).await.unwrap();
        assert!(
            off.script.contains("meta nfproto ipv6 counter drop"),
            "{}",
            off.script
        );
        assert!(off
            .report
            .applied
            .iter()
            .any(|l| l.contains("IPv6 not allowed")));
        assert!(FirewallApplier
            .render_lockdown(&s)
            .await
            .contains("meta nfproto ipv6 counter drop"));
        s.save_system_config(patronus_config::defaults::IPV6_ALLOW_KEY, "true")
            .await
            .unwrap();
        let back = FirewallApplier.render_script(&s, false).await.unwrap();
        assert!(!back.script.contains("meta nfproto ipv6 counter drop"));
    }

    async fn put_setting(s: &ConfigStore, k: &str, v: &str) {
        sqlx::query(
            "INSERT OR REPLACE INTO lan_settings (key, value, updated_at) VALUES (?, ?, 0)",
        )
        .bind(k)
        .bind(v)
        .execute(s.pool().unwrap())
        .await
        .unwrap();
    }

    /// The N in the report line "F filter rule(s), N NAT rule(s), A alias(es)".
    fn nat_count(r: &Rendered) -> usize {
        let line = r
            .report
            .applied
            .iter()
            .find(|l| l.contains("NAT rule(s)"))
            .expect("summary line");
        line.split("filter rule(s), ")
            .nth(1)
            .and_then(|t| t.split(' ').next())
            .and_then(|n| n.parse().ok())
            .unwrap_or_else(|| panic!("unparseable summary {line:?}"))
    }

    #[tokio::test]
    async fn service_rules_and_their_nat_are_rendered_and_counted_except_in_lockdown() {
        let s = seeded(&["eth0"], &["eth1"]).await;
        let off = FirewallApplier.render_script(&s, false).await.unwrap();
        put_setting(&s, "proxy.enabled", "1").await;
        put_setting(&s, "proxy.transparent", "1").await;
        let on = FirewallApplier.render_script(&s, false).await.unwrap();
        assert!(
            flat(&on.script).contains("web proxy intercept"),
            "{}",
            on.script
        );
        assert!(
            on.script
                .contains("tcp dport 3128 accept comment \"web proxy\""),
            "{}",
            on.script
        );
        assert!(!flat(&off.script).contains("web proxy"), "{}", off.script);
        // the interception redirect is one more NAT rule
        assert_eq!(nat_count(&on), nat_count(&off) + 1);
        // lockdown keeps only anti-lockout: no service rules at all
        let lock = FirewallApplier.render_script(&s, true).await.unwrap();
        assert!(!flat(&lock.script).contains("web proxy"), "{}", lock.script);
    }

    fn ha_ids() -> Vec<(String, Vec<String>)> {
        vec![(
            "eth1".to_string(),
            vec!["hav4_51".to_string(), "hav6_51".to_string()],
        )]
    }

    #[test]
    fn ha_identity_devices_join_the_nic_in_every_interface_match() {
        let src = "add rule inet patronus input iifname \"eth1\" tcp dport 443 accept\n\
add rule inet patronus forward iifname \"eth1\" oifname \"eth0\" accept\n\
add rule inet patronus forward iifname \"eth0\" oifname \"eth1\" ct state established accept\n\
add rule inet patronus input iifname { \"eth1\", \"vrf-red\" } udp dport 53 accept\n\
add rule inet patronus input iifname \"eth2\" accept\n";
        let out = via_ha_identity_devices(src, &ha_ids());
        let ids = "{ \"eth1\", \"hav4_51\", \"hav6_51\" }";
        assert!(out.contains(&format!("input iifname {ids} tcp dport 443 accept")));
        assert!(out.contains(&format!("iifname {ids} oifname \"eth0\" accept")));
        assert!(out.contains(&format!("iifname \"eth0\" oifname {ids} ct state")));
        assert!(out
            .contains("iifname { \"eth1\", \"vrf-red\", \"hav4_51\", \"hav6_51\" } udp dport 53"));
        assert!(
            out.contains("input iifname \"eth2\" accept"),
            "other devices stay"
        );
        assert_eq!(
            via_ha_identity_devices(src, &[]),
            src,
            "HA v2 off: nothing changes"
        );
        assert_eq!(via_ha_identity_devices(&out, &ha_ids()), out, "idempotent");
    }

    #[tokio::test]
    async fn ha_identity_devices_come_from_the_store_only_when_v2_is_on() {
        let s = seeded(&["eth0"], &["eth1"]).await;
        assert!(ha_identity_devices(&s).await.is_empty());
        sqlx::query(
            "INSERT INTO ha_vips (id, name, interface, address, vrid, mode, enabled, description, updated_at) VALUES (1, 'lan', '@lan', '10.0.0.1/24', 51, 'carp', 1, '', 0)",
        )
        .execute(s.pool().unwrap())
        .await
        .unwrap();
        assert!(ha_identity_devices(&s).await.is_empty(), "v2 flag not set");
        sqlx::query(
            "INSERT INTO lan_settings (key, value, updated_at) VALUES ('ha.v2', 'true', 0)",
        )
        .execute(s.pool().unwrap())
        .await
        .unwrap();
        assert_eq!(
            ha_identity_devices(&s).await,
            vec![(
                "eth1".to_string(),
                vec!["hav4_51".to_string(), "hav6_51".to_string()]
            )]
        );
    }

    #[tokio::test]
    async fn ha_identity_devices_merge_per_nic_without_repeating_an_id() {
        // kills `==` -> `!=` (the NIC lookup) and the deleted `!` (the duplicate guard)
        let s = seeded(&["eth0"], &["eth1"]).await;
        sqlx::query(
            "INSERT INTO lan_settings (key, value, updated_at) VALUES ('ha.v2', 'true', 0)",
        )
        .execute(s.pool().unwrap())
        .await
        .unwrap();
        // ORDER BY name: a (@lan = eth1, vrid 51), b (eth1, vrid 52), c (eth1, vrid 51 again), d (eth2, vrid 60)
        sqlx::query(
            "INSERT INTO ha_vips (id, name, interface, address, vrid, mode, enabled, description, updated_at) VALUES \
             (1, 'a', '@lan', '10.0.0.1/24', 51, 'carp', 1, '', 0), \
             (2, 'b', 'eth1', '10.0.1.1/24', 52, 'carp', 1, '', 0), \
             (3, 'c', 'eth1', '10.0.2.1/24', 51, 'carp', 1, '', 0), \
             (4, 'd', 'eth2', '10.0.3.1/24', 60, 'carp', 1, '', 0)",
        )
        .execute(s.pool().unwrap())
        .await
        .unwrap();
        let ids = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(
            ha_identity_devices(&s).await,
            vec![
                (
                    "eth1".to_string(),
                    ids(&["hav4_51", "hav6_51", "hav4_52", "hav6_52"])
                ),
                ("eth2".to_string(), ids(&["hav4_60", "hav6_60"])),
            ]
        );
    }

    #[tokio::test]
    async fn vrf_members_from_the_store_get_their_vrf_device_in_input_rules() {
        let s = seeded(&["eth0"], &["eth1"]).await;
        assert!(vrf_members(&s).await.is_empty());
        sqlx::query(
            "INSERT INTO vrf_instances (name, table_id, updated_at) VALUES ('red', 100, 0)",
        )
        .execute(s.pool().unwrap())
        .await
        .unwrap();
        // a member of a VRF that does not exist is ignored (the JOIN)
        sqlx::query(
            "INSERT INTO vrf_members (vrf, interface, updated_at) VALUES ('red', 'eth1', 0), ('ghost', 'eth2', 0)",
        )
        .execute(s.pool().unwrap())
        .await
        .unwrap();
        assert_eq!(
            vrf_members(&s).await,
            vec![("eth1".to_string(), "vrf-red".to_string())]
        );
        let r = FirewallApplier.render_script(&s, false).await.unwrap();
        assert!(
            flat(&r.script)
                .contains("input iifname { \"eth1\", \"vrf-red\" } tcp dport {22,443,80} accept"),
            "{}",
            r.script
        );
    }

    #[test]
    fn vrf_members_are_matched_on_their_vrf_device_for_input_rules() {
        let m = vec![("eth1".to_string(), "vrf-red".to_string())];
        let src = "add rule inet patronus input iifname \"eth1\" tcp dport {22,443,80} accept\n\
                   add rule inet patronus input iifname \"eth2\" tcp dport 22 accept\n\
                   add rule inet patronus forward iifname \"eth1\" accept\n";
        let out = via_vrf_devices(src, &m);
        assert!(
            out.contains("input iifname { \"eth1\", \"vrf-red\" } tcp dport {22,443,80} accept")
        );
        assert!(out.contains("input iifname \"eth2\" tcp dport 22 accept"));
        assert!(out.contains("forward iifname \"eth1\" accept"));
        assert_eq!(via_vrf_devices(src, &[]), src);
    }

    #[test]
    fn disable_forwarding_writes_zero_to_both_families() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("net/ipv4")).unwrap();
        std::fs::create_dir_all(d.path().join("net/ipv6/conf/all")).unwrap();
        std::fs::write(d.path().join("net/ipv4/ip_forward"), "1\n").unwrap();
        std::fs::write(d.path().join("net/ipv6/conf/all/forwarding"), "1\n").unwrap();
        let off = disable_forwarding(d.path());
        assert_eq!(
            off,
            vec!["net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding"]
        );
        for f in ["net/ipv4/ip_forward", "net/ipv6/conf/all/forwarding"] {
            assert_eq!(std::fs::read_to_string(d.path().join(f)).unwrap(), "0\n");
        }
        assert!(disable_forwarding(&d.path().join("missing")).is_empty());
    }

    #[test]
    fn bridges_stay_layer2_turns_br_netfilter_hooks_off_only_when_present() {
        let d = tempfile::tempdir().unwrap();
        // module absent: nothing to do, nothing created
        assert!(bridges_stay_layer2(d.path()).is_empty());
        assert!(!d.path().join("net/bridge").exists());
        std::fs::create_dir_all(d.path().join("net/bridge")).unwrap();
        for k in BRIDGE_NF_KEYS {
            std::fs::write(d.path().join(k), "1\n").unwrap();
        }
        // already-0 keys are left alone and not reported
        std::fs::write(d.path().join(BRIDGE_NF_KEYS[2]), "0\n").unwrap();
        assert_eq!(
            bridges_stay_layer2(d.path()),
            vec![
                "net.bridge.bridge-nf-call-iptables",
                "net.bridge.bridge-nf-call-ip6tables"
            ]
        );
        for k in BRIDGE_NF_KEYS {
            assert_eq!(
                std::fs::read_to_string(d.path().join(k)).unwrap().trim(),
                "0"
            );
        }
        assert!(bridges_stay_layer2(d.path()).is_empty());
    }

    #[tokio::test]
    async fn interfaces_behind_an_ipv4_gateway_get_outbound_nat_too() {
        // multi-WAN: a second uplink on OPT1 carrying a gateway (lane E)
        let s = seeded(&["eth0"], &["eth1"]).await;
        s.set_interface_role("eth5", Some("opt1")).await.unwrap();
        for (name, iface, fam) in [
            ("WAN2", "@opt1", "inet"),
            ("DIRECT", "eth6", "inet"),
            ("WAN1", "@wan", "inet"),
            ("V6ONLY", "eth7", "inet6"),
            ("NOPE", "@opt9", "inet"),
        ] {
            sqlx::query(
                "INSERT INTO route_gateways (name, interface, family, updated_at) VALUES (?, ?, ?, 0)",
            )
            .bind(name)
            .bind(iface)
            .bind(fam)
            .execute(s.pool().unwrap())
            .await
            .unwrap();
        }
        assert_eq!(
            auto_nat_devices(&s).await.unwrap(),
            vec!["eth0", "eth5", "eth6"],
            "WAN first, then gateway interfaces, no duplicates"
        );
        let out = FirewallApplier.render(&s).await.unwrap();
        for dev in ["eth0", "eth5", "eth6"] {
            assert_eq!(
                out.matches(&format!("oifname \"{dev}\" masquerade"))
                    .count(),
                1,
                "{dev}: {out}"
            );
        }
        assert!(
            !out.contains("oifname \"eth7\" masquerade"),
            "IPv6 is routed: {out}"
        );
        assert!(!out.contains("oifname \"eth1\" masquerade"), "{out}");
        // manual mode: none of the automatic ones
        set_outbound_nat_mode(&s, OutboundNatMode::Manual)
            .await
            .unwrap();
        let out = FirewallApplier.render(&s).await.unwrap();
        assert!(!out.contains("masquerade"), "{out}");
    }

    fn rule(name: &str, chain: ChainType, action: FirewallAction, iface: &str) -> FirewallRule {
        let mut r = FirewallRule::new(name.into(), chain, action);
        r.interface_in = Some(iface.into());
        r
    }

    #[tokio::test]
    async fn two_uplinks_get_reply_routing_and_one_does_not() {
        let s = seeded(&["eth0"], &["eth1"]).await;
        let out = FirewallApplier.render(&s).await.unwrap();
        assert!(
            !out.contains("reply_in"),
            "one uplink: nothing to render: {out}"
        );
        s.set_interface_role("eth5", Some("opt1")).await.unwrap();
        // a second interface with a role but no gateway / DHCP is no uplink
        assert!(!FirewallApplier
            .render(&s)
            .await
            .unwrap()
            .contains("reply_in"));
        sqlx::query("UPDATE interfaces SET gateway4 = '100.64.0.1' WHERE name = 'eth5'")
            .execute(s.pool().unwrap())
            .await
            .unwrap();
        let out = FirewallApplier.render(&s).await.unwrap();
        assert!(out.contains("add chain inet patronus reply_in { type filter hook prerouting priority -151; policy accept; }"), "{out}");
        assert!(out.contains("add chain inet patronus reply_out { type route hook output priority -150; policy accept; }"), "{out}");
        for dev in ["eth0", "eth5"] {
            assert!(
                out.contains(&format!("reply_in iifname \"{dev}\" ct state new ct mark set ct mark & 0x00ffffff | 0x0")),
                "{dev}: {out}"
            );
        }
        for chain in ["reply_in", "reply_out"] {
            assert!(out.contains(&format!("add rule inet patronus {chain} ct direction reply ct mark & 0xff000000 == 0x01000000 meta mark set meta mark & 0x00ffffff | 0x01000000")), "{chain}: {out}");
        }
        // the policy-routing marks (bits 0-17) are not touched by the mask
        assert_eq!(
            0xff00_0000u32 & (patronus_config::policy::GROUP_MARK_BASE | 0xffff),
            0
        );
        // the per-interface off switch
        sqlx::query("UPDATE interfaces SET reply_to = 0 WHERE name = 'eth5'")
            .execute(s.pool().unwrap())
            .await
            .unwrap();
        let out = FirewallApplier.render(&s).await.unwrap();
        assert!(!out.contains("reply_in"), "{out}");
        // lockdown never carries it
        sqlx::query("UPDATE interfaces SET reply_to = 1")
            .execute(s.pool().unwrap())
            .await
            .unwrap();
        assert!(!FirewallApplier
            .render_script(&s, true)
            .await
            .unwrap()
            .script
            .contains("reply_in"));
    }

    #[tokio::test]
    async fn floating_rules_render_interface_lists_as_sets_and_never_widen() {
        let s = seeded(&["eth0"], &["eth1"]).await;
        s.set_interface_role("eth5", Some("opt1")).await.unwrap();
        s.insert_firewall_rule(
            &rule(
                "multi",
                ChainType::Forward,
                FirewallAction::Drop,
                "@lan,@opt1",
            ),
            RuleOrigin::User,
        )
        .await
        .unwrap();
        let mut partly = rule(
            "partly",
            ChainType::Input,
            FirewallAction::Drop,
            "@wan,@opt7",
        );
        partly.protocol = Some(Protocol::Tcp);
        partly.dport = Some(PortSpec::Single(99));
        s.insert_firewall_rule(&partly, RuleOrigin::User)
            .await
            .unwrap();
        s.insert_firewall_rule(
            &rule(
                "nowhere",
                ChainType::Input,
                FirewallAction::Drop,
                "@opt7,@group:ghost",
            ),
            RuleOrigin::User,
        )
        .await
        .unwrap();
        let mut either = rule(
            "either",
            ChainType::Forward,
            FirewallAction::Accept,
            "@lan,@wan",
        );
        either.either = true;
        either.protocol = Some(Protocol::Udp);
        either.dport = Some(PortSpec::Single(5353));
        s.insert_firewall_rule(&either, RuleOrigin::User)
            .await
            .unwrap();
        let mut r = FirewallApplier.render_script(&s, false).await.unwrap();
        r.script = r.script.replace(" counter ", " "); // the hit counter is not what is asserted
        assert!(
            r.script
                .contains("forward iifname { \"eth1\", \"eth5\" } drop"),
            "{}",
            r.script
        );
        // one of two roles unassigned: narrowed to the assigned one, with a warning
        assert!(
            r.script
                .contains("input iifname \"eth0\" tcp dport 99 drop"),
            "{}",
            r.script
        );
        assert!(
            r.report
                .warnings
                .iter()
                .any(|w| w.contains("@opt7") && w.contains("applies to the others only")),
            "{:?}",
            r.report.warnings
        );
        // nothing assigned: skipped (not widened to any interface), warning names the tokens
        assert!(!r.script.contains("nowhere"), "{}", r.script);
        assert!(
            r.report
                .warnings
                .iter()
                .any(|w| w.contains("nowhere") && w.contains("skipped")),
            "{:?}",
            r.report.warnings
        );
        // direction any: inbound OR outbound
        assert!(
            r.script
                .contains("forward iifname { \"eth1\", \"eth0\" } udp dport 5353 accept"),
            "{}",
            r.script
        );
        assert!(
            r.script
                .contains("forward oifname { \"eth1\", \"eth0\" } udp dport 5353 accept"),
            "{}",
            r.script
        );
    }

    #[tokio::test]
    async fn interface_groups_render_as_sets_and_membership_changes_the_set() {
        let s = seeded(&["eth0"], &["eth1"]).await;
        s.set_interface_role("eth5", Some("opt1")).await.unwrap();
        crate::ifgroups::save(
            &s,
            &crate::ifgroups::InterfaceGroup {
                name: "trusted".into(),
                description: None,
                members: vec!["@lan".into(), "@opt1".into(), "vlan10".into()],
            },
        )
        .await
        .unwrap();
        s.insert_firewall_rule(
            &rule(
                "grp",
                ChainType::Forward,
                FirewallAction::Drop,
                "@group:trusted",
            ),
            RuleOrigin::User,
        )
        .await
        .unwrap();
        let mut nat = NatRule::new("nat-grp".into(), NatType::Masquerade);
        nat.interface_out = Some("@group:trusted".into());
        s.insert_nat_rule(&nat, RuleOrigin::User).await.unwrap();
        let out = FirewallApplier.render(&s).await.unwrap();
        let out = out.replace(" counter ", " ");
        assert!(
            out.contains("add set inet patronus ifgrp_trusted { type ifname; }"),
            "{out}"
        );
        assert!(
            out.contains(
                "add element inet patronus ifgrp_trusted { \"eth1\", \"eth5\", \"vlan10\" }"
            ),
            "{out}"
        );
        assert!(out.contains("forward iifname @ifgrp_trusted drop"), "{out}");
        assert!(
            out.contains("postrouting oifname @ifgrp_trusted masquerade"),
            "{out}"
        );
        // reassigning a role moves the member without touching the rule
        s.set_interface_role("eth5", None).await.unwrap();
        s.set_interface_role("eth6", Some("opt1")).await.unwrap();
        let out = FirewallApplier.render(&s).await.unwrap();
        let out = out.replace(" counter ", " ");
        assert!(out.contains("{ \"eth1\", \"eth6\", \"vlan10\" }"), "{out}");
        // an empty group skips the rule with a warning
        crate::ifgroups::save(
            &s,
            &crate::ifgroups::InterfaceGroup {
                name: "trusted".into(),
                description: None,
                members: vec!["@opt8".into()],
            },
        )
        .await
        .unwrap();
        let r = FirewallApplier.render_script(&s, false).await.unwrap();
        assert!(
            !r.script.contains("iifname @ifgrp_trusted drop"),
            "{}",
            r.script
        );
        assert!(
            r.report
                .warnings
                .iter()
                .any(|w| w.contains("@group:trusted")),
            "{:?}",
            r.report.warnings
        );
    }

    #[tokio::test]
    async fn rules_with_a_gateway_mark_their_traffic_for_policy_routing() {
        let s = seeded(&["eth0"], &["eth1"]).await;
        sqlx::query(
            "INSERT INTO route_gateways (name, interface, family, updated_at) VALUES ('WAN2', 'eth5', 'inet', 0)",
        )
        .execute(s.pool().unwrap())
        .await
        .unwrap();
        let mut r = FirewallRule::new("pbr".into(), ChainType::Forward, FirewallAction::Accept);
        r.interface_in = Some("@lan".into());
        r.protocol = Some(Protocol::Tcp);
        r.dport = Some(PortSpec::Single(8080));
        r.gateway = Some("WAN2".into());
        s.save_firewall_rule(&r).await.unwrap();
        let mut ghost = r.clone();
        ghost.name = "ghost".into();
        ghost.gateway = Some("NOPE".into());
        s.save_firewall_rule(&ghost).await.unwrap();
        let mut drop = r.clone();
        drop.name = "dropper".into();
        drop.action = FirewallAction::Drop;
        s.save_firewall_rule(&drop).await.unwrap();
        let out = FirewallApplier.render_script(&s, false).await.unwrap();
        let script = flat(&out.script);
        assert!(
            script.contains("add chain inet patronus pbr { type filter hook prerouting priority mangle; policy accept; }"),
            "{script}"
        );
        assert_eq!(
            script.matches("meta mark set").count(),
            1,
            "only the accept rule naming an existing gateway marks: {script}"
        );
        assert!(
            script.contains(
                "add rule inet patronus pbr iifname \"eth1\" tcp dport 8080 meta mark set 0x10001 comment \"policy route WAN2\""
            ),
            "{script}"
        );
        // the filter rule itself still passes the traffic
        assert!(
            script
                .contains("add rule inet patronus forward iifname \"eth1\" tcp dport 8080 accept"),
            "{script}"
        );
        let w = out.report.warnings.join("\n");
        assert!(w.contains("gateway \"NOPE\" does not exist"), "{w}");
        assert!(
            w.contains("dropper") && w.contains("no policy routing"),
            "{w}"
        );
        // no policy rules, no policy chain; lockdown never marks
        let lock = FirewallApplier
            .render_script(&s, true)
            .await
            .unwrap()
            .script;
        assert!(
            !lock.contains("chain inet patronus pbr") && !lock.contains("meta mark"),
            "{lock}"
        );
        let plain = seeded(&["eth0"], &["eth1"]).await;
        let p = FirewallApplier
            .render_script(&plain, false)
            .await
            .unwrap()
            .script;
        assert!(!p.contains("chain inet patronus pbr"), "{p}");
    }

    #[tokio::test]
    async fn report_counts_rendered_rules_and_render_shows_warnings() {
        let s = seeded(&["eth0"], &["eth1", "eth2"]).await;
        let r = FirewallApplier.render_script(&s, false).await.unwrap();
        // anti-lockout x2 LANs, LAN->fw x2, LAN->any x2; masquerade x1
        assert_eq!(
            r.report.applied,
            vec![
                "outbound NAT mode hybrid",
                "6 filter rule(s), 1 NAT rule(s), 0 alias(es)",
                "default-deny logging on",
                "MSS clamping on eth0"
            ]
        );
        let s1 = seeded(&["eth0"], &[]).await;
        let out = FirewallApplier.render(&s1).await.unwrap();
        assert!(out.starts_with("add table inet patronus\n"), "{out}");
        assert!(out.contains("oifname \"eth0\" masquerade"), "{out}");
        assert_eq!(
            out.matches("# warning: ").count(),
            2,
            "unassigned LAN rules are listed as warnings: {out}"
        );
        assert_eq!(FirewallApplier.name(), "firewall");
        assert_eq!(FirewallApplier.phase(), Phase::Firewall);
        assert_eq!(
            FirewallApplier.resource_kinds(),
            &[
                ResourceKind::FirewallRule,
                ResourceKind::NatRule,
                ResourceKind::Alias,
                ResourceKind::InterfaceGroup
            ]
        );
    }

    #[test]
    fn declarative_gateway_steers_only_inbound_forwarded_traffic() {
        let parse = |y: &str| {
            patronus_config::ConfigParser::parse_yaml(y)
                .expect("yaml")
                .remove(0)
        };
        let doc = |action: &str, direction: &str| {
            format!(
                r#"
- apiVersion: patronus.firewall/v1
  kind: FirewallRule
  metadata: {{ name: pbr }}
  spec:
    action: {action}
    interface: "@lan"
    direction: {direction}
    source: {{}}
    destination: {{ ports: [8080] }}
    protocol: tcp
    gateway: WAN2
    enabled: true
"#
            )
        };
        let (rules, _, _) = declarative_to_rules(&parse(&doc("allow", "both"))).unwrap();
        let steered: Vec<_> = rules.iter().filter(|r| r.gateway.is_some()).collect();
        assert_eq!(steered.len(), 1, "{rules:?}");
        assert_eq!(steered[0].chain, ChainType::Forward);
        assert_eq!(steered[0].interface_in.as_deref(), Some("@lan"));
        assert_eq!(steered[0].gateway.as_deref(), Some("WAN2"));
        // the rest (input, outbound placements) carry no gateway
        assert_eq!(rules.len(), 4);
        let e = declarative_to_rules(&parse(&doc("deny", "inbound")))
            .unwrap_err()
            .to_string();
        assert!(e.contains("needs action allow"), "{e}");
    }

    #[test]
    fn declarative_ports_and_nat_translate_one_rule_per_alternative() {
        let parse = |y: &str| {
            patronus_config::ConfigParser::parse_yaml(y)
                .expect("yaml")
                .remove(0)
        };
        let fw = parse(
            r#"
- apiVersion: patronus.firewall/v1
  kind: FirewallRule
  metadata: { name: ports }
  spec:
    action: deny
    interface: "@lan"
    direction: inbound
    source: {}
    destination: { ports: [22], port_ranges: [ { start: 6000, end: 6010 } ] }
    protocol: tcp
    enabled: true
"#,
        );
        let (rules, nats, _) = declarative_to_rules(&fw).unwrap();
        assert!(nats.is_empty());
        // input + forward, each: single port 22 and the range
        assert_eq!(rules.len(), 4, "{rules:?}");
        assert!(rules
            .iter()
            .any(|r| r.dport == Some(PortSpec::Single(22)) && r.chain == ChainType::Input));
        assert!(
            rules
                .iter()
                .any(|r| r.dport == Some(PortSpec::Range(6000, 6010))
                    && r.chain == ChainType::Forward)
        );
        assert!(rules.iter().all(|r| r.action == FirewallAction::Drop));

        let any = parse(
            r#"
- apiVersion: patronus.firewall/v1
  kind: FirewallRule
  metadata: { name: any }
  spec:
    action: allow
    interface: "@lan"
    direction: outbound
    source: {}
    destination: { ports: [] }
    enabled: true
"#,
        );
        let (rules, _, _) = declarative_to_rules(&any).unwrap();
        assert_eq!(rules.len(), 2);
        assert!(rules
            .iter()
            .all(|r| r.dport.is_none() && r.interface_out.is_some()));

        let pf = parse(
            r#"
- apiVersion: patronus.firewall/v1
  kind: NatRule
  metadata: { name: pf }
  spec:
    nat_type: dnat
    interface: "@wan"
    source: {}
    destination: { ports: [8080] }
    translation: { address: "192.168.1.10", ports: [80] }
    enabled: true
"#,
        );
        let (rules, nats, _) = declarative_to_rules(&pf).unwrap();
        assert!(rules.is_empty());
        assert_eq!(nats.len(), 2, "tcp + udp: {nats:?}");
        assert!(nats.iter().all(|n| n.dport == Some(PortSpec::Single(8080))
            && n.nat_type
                == NatType::Dnat {
                    to_address: "192.168.1.10".parse().unwrap(),
                    to_port: Some(80)
                }));
    }

    #[tokio::test]
    async fn gitops_resources_become_store_rows_and_replace_by_name() {
        let yaml = r#"
- apiVersion: patronus.firewall/v1
  kind: FirewallRule
  metadata:
    name: allow-web
  spec:
    action: allow
    interface: "@wan"
    source: { address: "0.0.0.0/0" }
    destination: { address: "192.168.1.10", ports: [80, 443] }
    protocol: tcp
    enabled: true
"#;
        let cfg = patronus_config::ConfigParser::parse_yaml(yaml)
            .expect("yaml")
            .remove(0);
        let s = seeded(&["eth0"], &["eth1"]).await;
        FirewallApplier.upsert_resource(&s, &cfg).await.unwrap();
        FirewallApplier.upsert_resource(&s, &cfg).await.unwrap();
        let rows: Vec<_> = s
            .load_firewall_rules_with_origin()
            .await
            .unwrap()
            .into_iter()
            .filter(|(_, o)| *o == RuleOrigin::Gitops)
            .collect();
        assert_eq!(rows.len(), 2, "input + forward, replaced not duplicated");
        let r = FirewallApplier.render_script(&s, false).await.unwrap();
        assert!(flat(&r.script).contains("forward iifname \"eth0\" ip saddr 0.0.0.0/0 ip daddr 192.168.1.10 tcp dport {80,443} accept"), "{}", r.script);
        FirewallApplier
            .delete_resource(&s, &ResourceKind::FirewallRule, "allow-web")
            .await
            .unwrap();
        assert!(s
            .load_firewall_rules_with_origin()
            .await
            .unwrap()
            .iter()
            .all(|(_, o)| *o != RuleOrigin::Gitops));
    }

    fn at(s: &str) -> chrono::NaiveDateTime {
        chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M").unwrap()
    }

    #[tokio::test]
    async fn ipv6_addresses_use_ip6_and_mixed_families_are_refused() {
        let s = seeded(&["eth0"], &["eth1"]).await;
        let mut r = FirewallRule::new("v6".into(), ChainType::Forward, FirewallAction::Reject);
        r.interface_in = Some("@lan".into());
        r.destination = Some("2001:db8:113::1".into());
        r.protocol = Some(Protocol::Tcp);
        r.dport = Some(PortSpec::Single(8080));
        r.log = true;
        let id = s.save_firewall_rule(&r).await.unwrap();
        let sc = flat(
            &FirewallApplier
                .render_script(&s, false)
                .await
                .unwrap()
                .script,
        );
        assert!(
            sc.contains(&format!(
                "forward iifname \"eth1\" ip6 daddr 2001:db8:113::1 tcp dport 8080 log prefix \"patronus[{id}] reject: \" group 7 reject with tcp reset"
            )),
            "{sc}"
        );
        let mut v6only = FirewallRule::new("v6only".into(), ChainType::Input, FirewallAction::Drop);
        v6only.ip_version = Some(patronus_core::types::IpVersion::V6);
        v6only.protocol = Some(Protocol::Icmp);
        s.save_firewall_rule(&v6only).await.unwrap();
        let sc = flat(
            &FirewallApplier
                .render_script(&s, false)
                .await
                .unwrap()
                .script,
        );
        assert!(
            sc.contains("input meta nfproto ipv6 meta l4proto ipv6-icmp icmpv6 type != { destination-unreachable, packet-too-big"),
            "{sc}"
        );
        let mut mixed = FirewallRule::new("mixed".into(), ChainType::Forward, FirewallAction::Drop);
        mixed.source = Some("10.0.0.0/8".into());
        mixed.destination = Some("2001:db8::/32".into());
        assert!(crate::nftables::render_filter_rule(&mixed, &Default::default()).is_err());
    }

    #[tokio::test]
    async fn aliases_render_as_sets_for_both_families_and_ports() {
        let s = seeded(&["eth0"], &["eth1"]).await;
        crate::aliases::save_alias(
            &s,
            &crate::aliases::Alias {
                name: "bad".into(),
                kind: crate::nftables::AliasKind::Host,
                entries: vec!["198.51.100.0/24".into(), "2001:db8:bad::/48".into()],
                description: None,
                resolved: Vec::new(),
                source: None,
            },
        )
        .await
        .unwrap();
        crate::aliases::save_alias(
            &s,
            &crate::aliases::Alias {
                name: "web".into(),
                kind: crate::nftables::AliasKind::Port,
                entries: vec!["80".into(), "443".into()],
                description: None,
                resolved: Vec::new(),
                source: None,
            },
        )
        .await
        .unwrap();
        let mut r = FirewallRule::new("blk".into(), ChainType::Forward, FirewallAction::Drop);
        r.source = Some("$bad".into());
        r.protocol = Some(Protocol::Tcp);
        r.dport = Some(PortSpec::Alias("web".into()));
        s.save_firewall_rule(&r).await.unwrap();
        let sc = flat(
            &FirewallApplier
                .render_script(&s, false)
                .await
                .unwrap()
                .script,
        );
        for want in [
            "add set inet patronus alias_bad_v4 { type ipv4_addr; flags interval;",
            "add element inet patronus alias_bad_v6 { 2001:db8:bad::/48 }",
            "add element inet patronus alias_web_ports { 80, 443 }",
            "forward ip saddr @alias_bad_v4 tcp dport @alias_web_ports drop",
            "forward ip6 saddr @alias_bad_v6 tcp dport @alias_web_ports drop",
        ] {
            assert!(sc.contains(want), "missing {want:?}:\n{sc}");
        }
    }

    #[tokio::test]
    async fn scheduled_rules_follow_the_clock() {
        let s = seeded(&["eth0"], &["eth1"]).await;
        crate::schedule::save_schedule(
            &s,
            &crate::schedule::Schedule {
                name: "school".into(),
                days: vec!["mon".into(), "tue".into()],
                start: "08:00".into(),
                end: "15:00".into(),
                description: None,
            },
        )
        .await
        .unwrap();
        let mut r = FirewallRule::new("games".into(), ChainType::Forward, FirewallAction::Drop);
        r.destination = Some("192.0.2.66".into());
        r.schedule = Some("school".into());
        s.save_firewall_rule(&r).await.unwrap();
        let mut ghost =
            FirewallRule::new("ghost".into(), ChainType::Forward, FirewallAction::Accept);
        ghost.schedule = Some("nope".into());
        s.save_firewall_rule(&ghost).await.unwrap();
        // Monday 10:00 = inside, Monday 16:00 / Wednesday 10:00 = outside
        let inside = FirewallApplier
            .render_script_at(&s, false, at("2026-10-12 10:00"))
            .await
            .unwrap();
        assert!(flat(&inside.script).contains("ip daddr 192.0.2.66 drop"));
        assert!(
            !flat(&inside.script).contains("comment \"ghost\""),
            "missing schedule: allow not granted"
        );
        for t in ["2026-10-12 16:00", "2026-10-14 10:00"] {
            let out = FirewallApplier
                .render_script_at(&s, false, at(t))
                .await
                .unwrap();
            assert!(!flat(&out.script).contains("192.0.2.66"), "{t}");
            assert!(out.report.applied.iter().any(|a| a.contains("inactive")));
        }
        let st = crate::schedule::scheduled_rule_states(&s, at("2026-10-12 10:00"))
            .await
            .unwrap();
        assert!(st.iter().any(|(_, a)| *a));
    }

    #[tokio::test]
    async fn port_forward_matches_the_inbound_interface_and_port_with_a_paired_accept() {
        let s = seeded(&["eth0"], &["eth1"]).await;
        let mut pf = NatRule::new(
            "ssh-in".into(),
            NatType::Dnat {
                to_address: "192.168.50.10".parse().unwrap(),
                to_port: Some(9000),
            },
        );
        pf.interface_in = Some("@wan".into());
        pf.protocol = Some(Protocol::Tcp);
        pf.dport = Some(PortSpec::Single(8022));
        pf.reflection = true;
        s.save_nat_rule(&pf).await.unwrap();
        let mut one = NatRule::new(
            "srv".into(),
            NatType::OneToOne {
                external: "203.0.113.5".parse().unwrap(),
                internal: "192.168.50.20".parse().unwrap(),
            },
        );
        one.interface_in = Some("@wan".into());
        one.interface_out = Some("@wan".into());
        s.save_nat_rule(&one).await.unwrap();
        let mut snat = NatRule::new(
            "manual".into(),
            NatType::Snat {
                to_address: "203.0.113.9".parse().unwrap(),
            },
        );
        snat.interface_out = Some("@wan".into());
        snat.source = Some("192.168.60.0/24".into());
        s.save_nat_rule(&snat).await.unwrap();
        let sc = flat(
            &FirewallApplier
                .render_script(&s, false)
                .await
                .unwrap()
                .script,
        );
        for want in [
            "prerouting iifname \"eth0\" tcp dport 8022 dnat ip to 192.168.50.10:9000",
            "forward ct status dnat ip daddr 192.168.50.10 tcp dport 9000 accept",
            "prerouting iifname \"eth0\" ip daddr 203.0.113.5 dnat ip to 192.168.50.20",
            "postrouting oifname \"eth0\" ip saddr 192.168.50.20 snat ip to 203.0.113.5",
            "postrouting oifname \"eth0\" ip saddr 192.168.60.0/24 snat ip to 203.0.113.9",
        ] {
            assert!(sc.contains(want), "missing {want:?}:\n{sc}");
        }
        assert!(!sc.contains("prerouting oifname"), "{sc}");
        // order: manual SNAT and 1:1 before the automatic masquerade
        let p = |x: &str| sc.find(x).unwrap();
        assert!(p("snat ip to 203.0.113.9") < p("Automatic outbound NAT"));
        assert!(p("snat ip to 203.0.113.5") < p("Automatic outbound NAT"));
        // port-forward accepts come after the user's forward rules
        assert!(p("forward iifname \"eth1\" accept") < p("ct status dnat"));

        set_outbound_nat_mode(&s, OutboundNatMode::Manual)
            .await
            .unwrap();
        let sc = flat(
            &FirewallApplier
                .render_script(&s, false)
                .await
                .unwrap()
                .script,
        );
        assert!(!sc.contains("Automatic outbound NAT") && sc.contains("snat ip to 203.0.113.9"));
        set_outbound_nat_mode(&s, OutboundNatMode::Automatic)
            .await
            .unwrap();
        let sc = flat(
            &FirewallApplier
                .render_script(&s, false)
                .await
                .unwrap()
                .script,
        );
        assert!(sc.contains("Automatic outbound NAT") && !sc.contains("snat ip to 203.0.113.9"));
        assert!(
            sc.contains("dnat ip to 192.168.50.10:9000"),
            "forwards are not outbound"
        );
        set_outbound_nat_mode(&s, OutboundNatMode::Disabled)
            .await
            .unwrap();
        let sc = flat(
            &FirewallApplier
                .render_script(&s, false)
                .await
                .unwrap()
                .script,
        );
        assert!(!sc.contains("Automatic outbound NAT") && !sc.contains("203.0.113.9"));
    }

    #[test]
    fn reflection_renders_hairpin_dnat_and_masquerade() {
        let mut pf = NatRule::new(
            "pf".into(),
            NatType::Dnat {
                to_address: "192.168.50.10".parse().unwrap(),
                to_port: Some(9000),
            },
        );
        pf.interface_in = Some("wan0".into());
        pf.protocol = Some(Protocol::Tcp);
        pf.dport = Some(PortSpec::Single(8022));
        pf.reflection = true;
        let ctx = crate::nftables::NatContext {
            inbound_addresses: vec![
                "203.0.113.2".parse().unwrap(),
                "2001:db8::2".parse().unwrap(),
            ],
        };
        let l = crate::nftables::render_nat_rule(&pf, &Default::default(), &ctx).unwrap();
        assert!(l.prerouting.iter().any(|x| x.contains(
            "iifname != \"wan0\" ip daddr { 203.0.113.2 } tcp dport 8022 dnat ip to 192.168.50.10:9000"
        )), "{l:?}");
        assert!(
            l.postrouting.iter().any(|x| {
                x.contains(
            "iifname != \"wan0\" ct status dnat ip daddr 192.168.50.10 tcp dport 9000 masquerade"
        )
            }),
            "{l:?}"
        );
        assert!(
            l.forward[0].starts_with("add rule inet patronus forward ct status dnat"),
            "{l:?}"
        );
        pf.dport = Some(PortSpec::Range(8000, 8010));
        assert!(crate::nftables::render_nat_rule(&pf, &Default::default(), &ctx).is_err());
        let mut v6 = NatRule::new(
            "v6".into(),
            NatType::Dnat {
                to_address: "2001:db8::10".parse().unwrap(),
                to_port: Some(80),
            },
        );
        v6.protocol = Some(Protocol::Tcp);
        v6.dport = Some(PortSpec::Single(8080));
        let l = crate::nftables::render_nat_rule(&v6, &Default::default(), &Default::default())
            .unwrap();
        assert!(
            l.prerouting[0].contains("dnat ip6 to [2001:db8::10]:80"),
            "{l:?}"
        );
    }

    #[test]
    fn gitops_schedule_becomes_a_named_schedule() {
        let yaml = r#"
- apiVersion: patronus.firewall/v1
  kind: FirewallRule
  metadata:
    name: kids-night
  spec:
    action: deny
    interface: "@lan"
    source: { address: "192.168.1.50" }
    destination: {}
    log: true
    schedule: { days: [mon, tue], time_range: { start: "22:00", end: "06:00" } }
    enabled: true
"#;
        let cfg = patronus_config::ConfigParser::parse_yaml(yaml)
            .expect("yaml")
            .remove(0);
        let (rules, _, sched) = declarative_to_rules(&cfg).unwrap();
        let sched = sched.unwrap();
        assert_eq!(sched.name, "gitops_kids_night");
        assert_eq!(sched.start, "22:00");
        assert!(rules
            .iter()
            .all(|r| r.log && r.schedule.as_deref() == Some("gitops_kids_night")));
    }

    #[test]
    fn interface_addresses_lists_only_that_interfaces_addresses() {
        let lo = interface_addresses("lo");
        assert!(lo.contains(&"127.0.0.1".parse().unwrap()), "{lo:?}");
        assert!(lo.iter().all(|a| a.is_loopback()), "{lo:?}");
        let has_v6_lo = std::fs::read_to_string("/proc/net/if_inet6")
            .map(|t| {
                t.lines()
                    .any(|l| l.ends_with(" lo") && l.starts_with("0000"))
            })
            .unwrap_or(false);
        if has_v6_lo {
            assert!(lo.contains(&"::1".parse().unwrap()), "{lo:?}");
        }
        assert!(interface_addresses("no-such-if0").is_empty());
    }

    #[tokio::test]
    async fn rule_with_a_missing_schedule_blocks_always_but_never_allows() {
        let s = seeded(&["eth0"], &["eth1"]).await;
        let mut allow = FirewallRule::new(
            "ghost-allow".into(),
            ChainType::Forward,
            FirewallAction::Accept,
        );
        allow.destination = Some("198.51.100.7".into());
        allow.schedule = Some("nope".into());
        s.save_firewall_rule(&allow).await.unwrap();
        let mut block = FirewallRule::new(
            "ghost-block".into(),
            ChainType::Forward,
            FirewallAction::Drop,
        );
        block.destination = Some("198.51.100.8".into());
        block.schedule = Some("nope".into());
        s.save_firewall_rule(&block).await.unwrap();
        let r = FirewallApplier.render_script(&s, false).await.unwrap();
        assert!(!flat(&r.script).contains("198.51.100.7"), "{}", r.script);
        assert!(
            flat(&r.script).contains("ip daddr 198.51.100.8"),
            "{}",
            r.script
        );
        assert!(r
            .report
            .warnings
            .iter()
            .any(|w| w.contains("ghost-allow") && w.contains("skipped")));
        assert!(r
            .report
            .warnings
            .iter()
            .any(|w| w.contains("ghost-block") && w.contains("enforcing it always")));
    }

    #[tokio::test]
    async fn nat_rules_are_counted_and_reflection_without_an_address_warns() {
        // "wan9" does not exist: no address for reflection
        let s = seeded(&["wan9"], &["lan9"]).await;
        let base = FirewallApplier.render_script(&s, false).await.unwrap();
        let mut pf = NatRule::new(
            "plain-forward".into(),
            NatType::Dnat {
                to_address: "192.168.50.10".parse().unwrap(),
                to_port: None,
            },
        );
        pf.interface_in = Some("@wan".into());
        pf.protocol = Some(Protocol::Tcp);
        pf.dport = Some(PortSpec::Single(8022));
        s.save_nat_rule(&pf).await.unwrap();
        let r = FirewallApplier.render_script(&s, false).await.unwrap();
        let count = |rep: &ApplyReport| {
            rep.applied
                .iter()
                .find_map(|l| {
                    l.split(", ")
                        .find(|p| p.ends_with("NAT rule(s)"))
                        .map(|p| p.split(' ').next().unwrap().parse::<u32>().unwrap())
                })
                .unwrap()
        };
        assert_eq!(count(&r.report), count(&base.report) + 1, "{:?}", r.report);
        assert!(
            !r.report.warnings.iter().any(|w| w.contains("reflection")),
            "no reflection asked: {:?}",
            r.report.warnings
        );
        let mut hairpin = pf.clone();
        hairpin.name = "hairpin".into();
        hairpin.dport = Some(PortSpec::Single(8023));
        hairpin.reflection = true;
        s.save_nat_rule(&hairpin).await.unwrap();
        let r = FirewallApplier.render_script(&s, false).await.unwrap();
        assert_eq!(count(&r.report), count(&base.report) + 2, "{:?}", r.report);
        assert!(
            r.report
                .warnings
                .iter()
                .any(|w| w.contains("hairpin")
                    && w.contains("NAT reflection needs an address on wan9")),
            "{:?}",
            r.report.warnings
        );
    }

    #[test]
    fn only_fe80_slash_10_counts_as_link_local() {
        let ll = |s: &str| is_link_local_v6(&s.parse().unwrap());
        assert!(ll("fe80::1") && ll("febf::1"));
        assert!(!ll("fec0::1") && !ll("fe00::1") && !ll("2001:db8::1") && !ll("::1"));
    }

    #[tokio::test]
    async fn vpn_rules_are_counted_and_ipsec_exemption_precedes_masquerade() {
        let s = seeded(&["eth0"], &["eth1"]).await;
        let counts = |rep: &ApplyReport| {
            let line = rep
                .applied
                .iter()
                .find(|l| l.contains("filter rule(s)"))
                .unwrap_or_else(|| panic!("no count line: {rep:?}"));
            let n = |suffix: &str| {
                line.split(", ")
                    .find(|p| p.ends_with(suffix))
                    .map(|p| p.split(' ').next().unwrap().parse::<usize>().unwrap())
                    .unwrap()
            };
            (n("filter rule(s)"), n("NAT rule(s)"))
        };
        let base = FirewallApplier.render_script(&s, false).await.unwrap();
        let (f0, n0) = counts(&base.report);
        let pool = s.pool().unwrap();
        sqlx::query(
            "INSERT INTO wg_interfaces (name, private_key, listen_port, updated_at)
             VALUES ('wg0','k',51820,0)",
        )
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO ipsec_tunnels (name, remote_address, psk, local_ts, remote_ts, updated_at)
             VALUES ('siteb','198.51.100.2','x','192.168.50.0/24, fd00:50::/64','10.2.0.0/16,fd00:2::/64',0)",
        )
        .execute(pool)
        .await
        .unwrap();
        let r = FirewallApplier.render_script(&s, false).await.unwrap();
        // filter: WireGuard port, IKE, ESP, then input+forward per family
        // pair (v4, v6) = 3 + 4; NAT: one exemption per family pair = 2
        assert_eq!(counts(&r.report), (f0 + 7, n0 + 2), "{:?}", r.report);
        let sc = &flat(&r.script);
        let exempt = sc
            .find("postrouting ip saddr 192.168.50.0/24 ip daddr 10.2.0.0/16 accept")
            .unwrap_or_else(|| panic!("no IPsec NAT exemption: {sc}"));
        let masq = sc
            .find("oifname \"eth0\" masquerade")
            .unwrap_or_else(|| panic!("no masquerade: {sc}"));
        assert!(
            exempt < masq,
            "site-to-site traffic must skip NAT before the masquerade: {sc}"
        );
        // lockdown renders no VPN rules at all
        let l = FirewallApplier.render_script(&s, true).await.unwrap();
        assert!(!flat(&l.script).contains("51820"), "{}", l.script);
        assert!(!flat(&l.script).contains("IPsec"), "{}", l.script);
    }

    #[test]
    fn match_either_pairs_follow_the_chain_direction() {
        let a = Some("eth0".to_string());
        let mut r = FirewallRule::new("e".into(), ChainType::Input, FirewallAction::Accept);
        r.either = true;
        // Input: inbound side only
        assert_eq!(
            iface_pairs(&r, &[a.clone(), None], &[None]),
            vec![(a.clone(), None), (None, None)]
        );
        // Output: outbound side only
        r.chain = ChainType::Output;
        assert_eq!(
            iface_pairs(&r, &[a.clone(), None], &[None]),
            vec![(None, a.clone())]
        );
        // Forward: both sides for a device, one unrestricted entry for "no interface"
        r.chain = ChainType::Forward;
        assert_eq!(
            iface_pairs(&r, &[a.clone(), None], &[None]),
            vec![(a.clone(), None), (None, a.clone()), (None, None)]
        );
    }

    /// A NAT rule warns about an unassigned role only when one is really missing.
    #[tokio::test]
    async fn nat_rule_warns_only_for_a_role_that_is_missing() {
        let s = seeded(&["eth0"], &["eth1"]).await;
        let mut nat = NatRule::new("nat-wan".into(), NatType::Masquerade);
        nat.interface_out = Some("@wan".into());
        s.insert_nat_rule(&nat, RuleOrigin::User).await.unwrap();
        let r = FirewallApplier.render_script(&s, false).await.unwrap();
        assert!(r.script.contains("oifname \"eth0\""), "{}", r.script);
        assert!(
            !r.report.warnings.iter().any(|w| w.contains("nat-wan")),
            "{:?}",
            r.report.warnings
        );
        nat.name = "nat-half".into();
        nat.interface_out = Some("@wan,@opt7".into());
        s.insert_nat_rule(&nat, RuleOrigin::User).await.unwrap();
        let r = FirewallApplier.render_script(&s, false).await.unwrap();
        assert!(
            r.report.warnings.iter().any(|w| w.contains("nat-half")
                && w.contains("@opt7")
                && w.contains("applies to the others only")),
            "{:?}",
            r.report.warnings
        );
    }
}
