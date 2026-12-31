//! Firewall rule and NAT rule administration, shared by the web page (`patronus-web`'s
//! `FirewallManager`) and the command line (`patronus firewall rule|nat`): one parser, one set of
//! allowed values, one validate -> history -> store -> apply -> undo-on-failure path.
//!
//! The caller serialises edits (the web manager holds its edit lock; the command line is one
//! process) and chooses the `actor` that the config history and the audit log name (`web`, `cli`).

use crate::aliases;
use crate::applier::{outbound_nat_mode, set_outbound_nat_mode, OutboundNatMode};
use crate::nftables::NatContext;
use crate::schedule;
use patronus_config::{Applier, ConfigStore, RuleOrigin};
use patronus_core::types::{
    ChainType, FirewallAction, FirewallRule as CoreFirewallRule, IpVersion, NatRule as CoreNatRule,
    NatType, PortSpec, Protocol,
};
use serde::{Deserialize, Serialize};

fn store_err(e: patronus_core::Error) -> anyhow::Error {
    anyhow::anyhow!("{e}")
}

// ---------------------------------------------------------------------------
// the allowed values: ONE list, used by the parsers below, the web form's JSON and the clap
// `value_parser`s of `patronus firewall rule|nat`
// ---------------------------------------------------------------------------

/// "a, b or c": how an error names the allowed values.
pub fn one_of(list: &[&str]) -> String {
    match list.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} or {last}", rest.join(", ")),
        Some((last, _)) => last.to_string(),
        None => String::new(),
    }
}

/// "Any" in a rule's address, port, protocol and interface fields.
pub const ANY: &str = "any";
/// The NAT target of a MASQUERADE rule.
pub const MASQUERADE_TARGET: &str = "masquerade";

/// What a rule does with matching traffic.
pub const ACTIONS: &[&str] = &["accept", "drop", "reject"];
/// The chain a rule belongs to.
pub const CHAINS: &[&str] = &["input", "forward", "output"];
/// The chain a rule goes into when none is named.
pub const DEFAULT_CHAIN: &str = "input";
/// Protocols of a rule (`any` = every protocol).
pub const PROTOCOLS: &[&str] = &["tcp", "udp", "icmp", "any"];
/// Which side of the packet the interface of a floating rule names.
pub const DIRECTIONS: &[&str] = &["in", "out", "any"];
/// IP families of a rule.
pub const IP_VERSIONS: &[&str] = &["ipv4", "ipv6", "any"];
/// ICMP messages a rule can name.
pub const ICMP_TYPES: &[&str] = &["ping", "ping-reply", "any"];
/// Where a rule can be moved to.
pub const MOVES: &[&str] = &["up", "down", "top", "bottom"];
/// Kinds of NAT rule.
pub const NAT_TYPES: &[&str] = &["MASQUERADE", "SNAT", "DNAT", "1:1", "NPTv6"];
/// Protocols of a port forward.
pub const NAT_PROTOCOLS: &[&str] = &["tcp", "udp", "any"];
/// Outbound NAT modes (`crate::OutboundNatMode`).
pub const OUTBOUND_MODES: &[&str] = &["automatic", "hybrid", "manual", "disabled"];

/// The JSON fields a rule body may carry (the fields of [`FirewallRule`]).
pub const RULE_FIELDS: &[&str] = &[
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
/// matched far more traffic than the admin wrote (audit 2026-12-22, FW-017/019/020). The error text is the answer for the admin.
pub fn strict_rule(body: serde_json::Value) -> Result<FirewallRule, String> {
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
            return Err(msg.trim_end().to_string());
        }
    }
    serde_json::from_value(body).map_err(|e| format!("Invalid rule: {e}"))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallRuleView {
    pub id: u32,
    pub name: String,
    pub action: String,
    pub interface: String,
    pub protocol: String,
    pub source: String,
    pub destination: String,
    pub port: String,
    pub description: String,
    pub enabled: bool,
    pub chain: String,
    // Pre-computed display strings to avoid complex template expressions
    pub protocol_display: String,
    pub source_display: String,
    pub destination_display: String,
    pub port_display: String,
    /// "LAN"/"WAN"/"MGMT" for role tokens (@lan...), else the device name.
    pub interface_display: String,
    /// "system" (anti-lockout, not deletable), "default", "user", "gitops".
    pub origin: String,
    /// Forward chain: outbound interface token ("any" if none).
    pub interface_out: String,
    pub log: bool,
    /// Schedule name ("" = always).
    pub schedule: String,
    /// ipv4 | ipv6 | any
    pub ip_version: String,
    /// "IPv4 + IPv6" | "IPv4 only" | "IPv6 only" (the list shows this)
    #[serde(default)]
    pub family_display: String,
    /// ICMP rules: ping | ping-reply | any
    #[serde(default)]
    pub icmp_type: String,
    /// An IPv4-only ICMP rule the page offers to extend to IPv6.
    #[serde(default)]
    pub can_add_ipv6: bool,
    /// Policy routing: gateway or gateway group this traffic is sent
    /// through ("" = the default route).
    #[serde(default)]
    pub gateway: String,
    /// Floating rules: which side of the packet `interface` names: in | out | any.
    #[serde(default)]
    pub direction: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NatRuleView {
    pub id: u32,
    pub name: String,
    /// MASQUERADE | SNAT | DNAT | 1:1
    pub rule_type: String,
    /// Display form of the interface (WAN / LAN / device).
    pub interface: String,
    /// The stored interface token (`@wan`, device, `any`), for edit forms.
    pub interface_raw: String,
    pub source: String,
    pub destination: String,
    pub target: String,
    /// 1:1 NAT: external address.
    pub external_address: String,
    pub protocol: String,
    /// Port forward: external port(s) ("any" if none).
    pub external_port: String,
    pub reflection: bool,
    pub description: String,
    pub enabled: bool,
    /// "system", "default", "user" or "gitops".
    pub origin: String,
}

impl FirewallRuleView {
    /// The rule as the editor sends it back (what `patronus firewall rule edit` starts from).
    pub fn to_spec(&self) -> FirewallRule {
        let none_if_any = |v: &str| Some(v.to_string()).filter(|v| v != "any" && !v.is_empty());
        FirewallRule {
            id: Some(self.id),
            name: Some(self.name.clone()),
            chain: Some(self.chain.clone()),
            action: self.action.to_ascii_lowercase(),
            interface: self.interface.clone(),
            interface_out: none_if_any(&self.interface_out),
            direction: none_if_any(&self.direction),
            protocol: self.protocol.clone(),
            source: self.source.clone(),
            destination: self.destination.clone(),
            port: self.port.clone(),
            description: self.description.clone(),
            enabled: self.enabled,
            log: self.log,
            schedule: Some(self.schedule.clone()).filter(|v| !v.is_empty()),
            ip_version: none_if_any(&self.ip_version),
            icmp_type: none_if_any(&self.icmp_type),
            gateway: Some(self.gateway.clone()).filter(|v| !v.is_empty()),
            before: None,
            expires_in: None,
        }
    }
}

impl NatRuleView {
    /// The NAT rule as the editor sends it back (what `patronus firewall nat edit` starts from).
    pub fn to_spec(&self) -> NatRule {
        let none_if_any = |v: &str| Some(v.to_string()).filter(|v| v != ANY && !v.is_empty());
        NatRule {
            id: Some(self.id),
            name: Some(self.name.clone()),
            rule_type: self.rule_type.clone(),
            interface: self.interface_raw.clone(),
            source: self.source.clone(),
            destination: self.destination.clone(),
            target: self.target.clone(),
            description: self.description.clone(),
            enabled: self.enabled,
            protocol: none_if_any(&self.protocol),
            external_port: none_if_any(&self.external_port),
            external_address: Some(self.external_address.clone()).filter(|v| !v.is_empty()),
            reflection: self.reflection,
        }
    }
}

impl std::fmt::Display for FirewallRuleView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: {} {} -> {}",
            self.name, self.action, self.source, self.destination
        )
    }
}

impl std::fmt::Display for NatRuleView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: {} {} -> {}",
            self.description, self.rule_type, self.source, self.target
        )
    }
}

pub fn parse_addr_port(s: &str) -> anyhow::Result<(std::net::IpAddr, Option<u16>)> {
    let bad = || anyhow::anyhow!("Invalid NAT target {s:?} (address or address:port)");
    if let Ok(a) = s.parse::<std::net::IpAddr>() {
        return Ok((a, None));
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (a, p) = rest.split_once("]:").ok_or_else(bad)?;
        let port = p.parse::<u16>().ok().filter(|p| *p != 0).ok_or_else(bad)?;
        return Ok((a.parse().map_err(|_| bad())?, Some(port)));
    }
    let (a, p) = s.rsplit_once(':').ok_or_else(bad)?;
    let port = p.parse::<u16>().ok().filter(|p| *p != 0).ok_or_else(bad)?;
    Ok((
        a.parse::<std::net::Ipv4Addr>().map_err(|_| bad())?.into(),
        Some(port),
    ))
}

/// Interpret the `rule_type`/`target` fields of an incoming `NatRule` API
/// payload into a typed `NatType`. `target` holds the literal
/// "masquerade", an `address[:port]` (`[v6]:port`), or the internal
/// address of a 1:1 NAT. This never splices the raw string into an
/// nftables script itself (the injection-safety checks live in
/// `crate::nftables`, which still runs on the typed rule).
pub fn parse_nat_type(
    rule_type: &str,
    target: &str,
    external: Option<&str>,
) -> anyhow::Result<NatType> {
    let t = target.trim();
    let kind = rule_type
        .trim()
        .to_ascii_uppercase()
        .replace(['-', ' '], "_");
    if t.eq_ignore_ascii_case(MASQUERADE_TARGET) || kind == "MASQUERADE" || kind == "NAT" {
        return Ok(NatType::Masquerade);
    }
    if matches!(kind.as_str(), "NPT" | "NPTV6" | "NPT_V6") {
        let ext = external
            .map(str::trim)
            .filter(|e| !e.is_empty())
            .ok_or_else(|| {
                anyhow::anyhow!("Invalid NPTv6 rule: the external prefix is required")
            })?;
        crate::nftables::npt_prefix(ext).map_err(|e| anyhow::anyhow!("{e}"))?;
        crate::nftables::npt_prefix(t).map_err(|e| anyhow::anyhow!("{e}"))?;
        return Ok(NatType::Npt {
            external: ext.to_string(),
            internal: t.to_string(),
        });
    }
    let (to_address, to_port) = parse_addr_port(t)?;
    match kind.as_str() {
        "DNAT" | "PORT_FORWARD" | "PORTFORWARD" | "RDR" => Ok(NatType::Dnat {
            to_address,
            to_port,
        }),
        "1:1" | "ONE_TO_ONE" | "ONETOONE" | "BINAT" => {
            if to_port.is_some() {
                anyhow::bail!("Invalid 1:1 NAT: the internal address takes no port");
            }
            let ext = external
                .map(str::trim)
                .filter(|e| !e.is_empty())
                .ok_or_else(|| anyhow::anyhow!("Invalid 1:1 NAT: external_address is required"))?;
            Ok(NatType::OneToOne {
                external: ext
                    .parse()
                    .map_err(|_| anyhow::anyhow!("Invalid 1:1 external address {ext:?}"))?,
                internal: to_address,
            })
        }
        "SNAT" => {
            if to_port.is_some() {
                anyhow::bail!("Invalid SNAT target {target:?}: no port");
            }
            Ok(NatType::Snat { to_address })
        }
        other => {
            anyhow::bail!("Invalid NAT type {other:?} (MASQUERADE, SNAT, DNAT/port forward or 1:1)")
        }
    }
}

pub fn any_or(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() || t.eq_ignore_ascii_case("any") || t.eq_ignore_ascii_case("all") {
        None
    } else {
        Some(t.to_string())
    }
}

/// Validate an interface field: "any", a role token (`@wan`, `@lan`, `@optN`, `@mgmt`), a device
/// name (checked again by the nft layer), an interface group (`@group:NAME`) or a comma separated
/// list of those (`@lan,@wan,eth3`). Whether a named group exists is checked by
/// [`RuleAdmin::check_groups`].
pub fn interface_field(s: &str) -> anyhow::Result<Option<String>> {
    crate::ifgroups::check_field(s).map_err(|e| match e {
        patronus_core::Error::Config(m) => anyhow::anyhow!("{m}"),
        e => anyhow::anyhow!("{e}"),
    })
}

pub fn display_one(v: &str) -> String {
    if let Some(g) = crate::ifgroups::group_of(v) {
        return format!("group {g}");
    }
    match v.strip_prefix('@') {
        Some(r) => r.to_uppercase(),
        None => v.to_string(),
    }
}

pub fn display_iface(v: Option<&str>) -> String {
    match v {
        None => "any".into(),
        Some(l) => crate::ifgroups::tokens(l)
            .iter()
            .map(|t| display_one(t))
            .collect::<Vec<_>>()
            .join(", "),
    }
}

/// An interface field as the nft probe renders it: any role / group / list stands for one
/// device.
pub fn probe_iface(f: &mut Option<String>) {
    if f.as_deref()
        .is_some_and(|v| v.contains('@') || v.contains(','))
    {
        *f = Some("probe0".into());
    }
}

pub fn parse_protocol(s: &str) -> anyhow::Result<Option<Protocol>> {
    Ok(match s.trim().to_ascii_lowercase().as_str() {
        "tcp" => Some(Protocol::Tcp),
        "udp" => Some(Protocol::Udp),
        "icmp" | "icmpv6" | "ipv6-icmp" => Some(Protocol::Icmp),
        "any" | "all" | "" => None,
        other => anyhow::bail!("Invalid protocol {other:?} ({})", one_of(PROTOCOLS)),
    })
}

/// The ICMP message of a rule, by plain name (`patronus_core::types::ICMP_TYPES`); the protocol's
/// own type names are accepted too. `None` = every message.
pub fn parse_icmp_type(s: Option<&str>) -> anyhow::Result<Option<String>> {
    Ok(match s.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") | Some("any") | Some("all") => None,
        Some("ping" | "echo-request" | "echo" | "ping-request") => Some("ping".into()),
        Some("ping-reply" | "pong" | "echo-reply") => Some("ping-reply".into()),
        Some(o) => anyhow::bail!("Invalid icmp_type {o:?} ({})", one_of(ICMP_TYPES)),
    })
}

/// "80", "8000-8010", "22,443", "$alias", "any" -> PortSpec.
pub fn parse_ports(port: &str) -> anyhow::Result<Option<PortSpec>> {
    let port = port.trim();
    if port.is_empty() || port.eq_ignore_ascii_case("any") {
        return Ok(None);
    }
    if let Some(a) = port.strip_prefix('$') {
        if !crate::nftables::is_valid_alias_name(a) {
            anyhow::bail!("Invalid port alias {port:?}");
        }
        return Ok(Some(PortSpec::Alias(a.to_string())));
    }
    let parse = |p: &str| {
        p.trim()
            .parse::<u16>()
            .ok()
            .filter(|n| *n != 0)
            .ok_or_else(|| anyhow::anyhow!("Invalid port {port:?}"))
    };
    Ok(Some(if let Some((lo, hi)) = port.split_once('-') {
        let (lo, hi) = (parse(lo)?, parse(hi)?);
        if lo > hi {
            anyhow::bail!("Invalid port range {port:?}");
        }
        PortSpec::Range(lo, hi)
    } else if port.contains(',') {
        PortSpec::Multiple(port.split(',').map(parse).collect::<anyhow::Result<_>>()?)
    } else {
        PortSpec::Single(parse(port)?)
    }))
}

pub fn port_display(p: Option<&PortSpec>) -> String {
    p.map(|p| {
        p.to_string()
            .trim_matches(|c| c == '{' || c == '}')
            .to_string()
    })
    .unwrap_or_else(|| "any".into())
}

pub fn parse_ip_version(s: Option<&str>) -> anyhow::Result<Option<IpVersion>> {
    Ok(match s.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") | Some("any") | Some("both") => None,
        Some("ipv4") | Some("inet4") | Some("4") | Some("v4") => Some(IpVersion::V4),
        Some("ipv6") | Some("inet6") | Some("6") | Some("v6") => Some(IpVersion::V6),
        Some(o) => anyhow::bail!("Invalid ip_version {o:?} ({})", one_of(IP_VERSIONS)),
    })
}

/// Where to move a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Move {
    Up,
    Down,
    Top,
    Bottom,
}

impl Move {
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        Ok(match s.trim().to_ascii_lowercase().as_str() {
            "up" => Move::Up,
            "down" => Move::Down,
            "top" => Move::Top,
            "bottom" => Move::Bottom,
            o => anyhow::bail!("Invalid direction {o:?} ({})", MOVES.join(", ")),
        })
    }
}

/// "Allow this, just above rule N": what the web API (`POST /api/firewall/rules/allow-above`) and
/// `patronus firewall rule allow-above` ask for.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AllowAbove {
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

impl AllowAbove {
    /// The accept rule to create, placed just before `above` (`target`), with the chain and
    /// interface of `target` unless named.
    pub fn rule(&self, target: &FirewallRuleView) -> FirewallRule {
        let proto = self.protocol.clone().unwrap_or_else(|| "any".into());
        let port = self.port.clone().unwrap_or_else(|| "any".into());
        let name = self.name.clone().unwrap_or_else(|| {
            format!(
                "Allow {} to {}{}",
                self.source.as_deref().unwrap_or("any"),
                self.destination.as_deref().unwrap_or("any"),
                if port == "any" {
                    String::new()
                } else {
                    format!(" port {port}")
                }
            )
        });
        FirewallRule {
            id: None,
            name: Some(name),
            chain: Some(self.chain.clone().unwrap_or_else(|| target.chain.clone())),
            action: "accept".into(),
            interface: self
                .interface
                .clone()
                .unwrap_or_else(|| target.interface.clone()),
            interface_out: None,
            direction: None,
            protocol: proto,
            source: self.source.clone().unwrap_or_else(|| "any".into()),
            destination: self.destination.clone().unwrap_or_else(|| "any".into()),
            port,
            description: format!("allowed above rule {}", self.above),
            enabled: true,
            log: false,
            schedule: None,
            ip_version: None,
            icmp_type: None,
            gateway: None,
            before: Some(self.above),
            expires_in: self.expires_in.clone(),
        }
    }
}

/// The rule and NAT administration over a store and the firewall applier.
pub struct RuleAdmin<'a> {
    pub store: &'a ConfigStore,
    pub applier: &'a dyn Applier,
    /// Named in the config history and the audit log.
    pub actor: &'a str,
}

impl<'a> RuleAdmin<'a> {
    pub fn new(store: &'a ConfigStore, applier: &'a dyn Applier, actor: &'a str) -> Self {
        Self {
            store,
            applier,
            actor,
        }
    }

    async fn alias_map(&self) -> anyhow::Result<crate::nftables::AliasMap> {
        Ok(aliases::alias_map(
            &aliases::load_aliases(self.store).await.map_err(store_err)?,
        ))
    }

    /// Record the pre-change configuration (config history / rollback).
    pub async fn snapshot(&self, what: String) -> anyhow::Result<()> {
        self.store
            .snapshot(self.actor, &format!("before {what}"))
            .await
            .map(|_| ())
            .map_err(store_err)
    }

    pub async fn audit(&self, action: &str, entity: &str, id: &str, details: serde_json::Value) {
        let _ = self
            .store
            .audit(self.actor, action, entity, Some(id), &details)
            .await;
    }

    /// Load the stored rules into the kernel.
    pub async fn push(&self) -> anyhow::Result<()> {
        self.applier
            .apply(self.store)
            .await
            .map(|_| ())
            .map_err(|e| anyhow::anyhow!("failed to apply firewall to nftables: {e}"))
    }

    /// Strictly translate an API rule into the typed rule nftables gets.
    /// Unknown values are rejected ("Invalid ..." -> 400) instead of being
    /// silently widened or flipped.
    pub fn rule_to_core(id: Option<u64>, rule: &FirewallRule) -> anyhow::Result<CoreFirewallRule> {
        let protocol = parse_protocol(&rule.protocol)?;
        // "icmpv6" names the IPv6 half by itself
        let proto_v6 = matches!(
            rule.protocol.trim().to_ascii_lowercase().as_str(),
            "icmpv6" | "ipv6-icmp"
        );
        let mut ip_version = parse_ip_version(rule.ip_version.as_deref())?;
        if proto_v6 {
            match ip_version {
                None => ip_version = Some(IpVersion::V6),
                Some(IpVersion::V4) => {
                    anyhow::bail!("Invalid rule: icmpv6 is IPv6, the rule says IPv4")
                }
                Some(IpVersion::V6) => {}
            }
        }
        let icmp_type = parse_icmp_type(rule.icmp_type.as_deref())?;
        if icmp_type.is_some() && protocol != Some(Protocol::Icmp) {
            anyhow::bail!("Invalid rule: an ICMP type needs protocol icmp");
        }
        let dport = parse_ports(&rule.port)?;
        if dport.is_some() && !matches!(protocol, Some(Protocol::Tcp | Protocol::Udp)) {
            anyhow::bail!("Invalid rule: a port needs protocol tcp or udp");
        }
        let action = match rule.action.trim().to_ascii_lowercase().as_str() {
            "accept" | "allow" | "pass" => FirewallAction::Accept,
            "drop" | "deny" | "block" => FirewallAction::Drop,
            "reject" => FirewallAction::Reject,
            other => anyhow::bail!("Invalid action {other:?} ({})", one_of(ACTIONS)),
        };
        let chain = match rule
            .chain
            .as_deref()
            .unwrap_or(DEFAULT_CHAIN)
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "input" | "" => ChainType::Input,
            "forward" => ChainType::Forward,
            "output" => ChainType::Output,
            other => anyhow::bail!("Invalid chain {other:?} ({})", one_of(CHAINS)),
        };
        let iface = interface_field(&rule.interface)?;
        // direction: which side of the packet the interface list names (floating rules)
        let direction = match rule
            .direction
            .as_deref()
            .map(|d| d.trim().to_ascii_lowercase())
            .as_deref()
        {
            None | Some("") => None,
            Some("in" | "inbound") => Some("in"),
            Some("out" | "outbound") => Some("out"),
            Some("any" | "either" | "both") => Some("any"),
            Some(o) => anyhow::bail!("Invalid direction {o:?} ({})", one_of(DIRECTIONS)),
        };
        let mut either = false;
        let (interface_in, mut interface_out) = match (chain.clone(), direction) {
            (ChainType::Output, None | Some("out" | "any")) => (None, iface),
            (ChainType::Output, Some("in")) => {
                anyhow::bail!("Invalid direction: the output chain has no inbound interface")
            }
            (ChainType::Input, Some("out")) => {
                anyhow::bail!("Invalid direction: the input chain has no outbound interface")
            }
            (ChainType::Forward, Some("out")) => (None, iface),
            (ChainType::Forward, Some("any")) => {
                either = iface.is_some();
                (iface, None)
            }
            _ => (iface, None),
        };
        if chain == ChainType::Forward && direction != Some("out") {
            if let Some(o) = rule.interface_out.as_deref() {
                interface_out = interface_field(o)?;
                if either && interface_out.is_some() {
                    anyhow::bail!(
                        "Invalid direction: 'any' matches the interface list on either side, so \
                         it cannot be combined with an outbound interface"
                    );
                }
            }
        }
        let name = rule
            .name
            .clone()
            .filter(|n| !n.trim().is_empty())
            .unwrap_or_else(|| rule.description.clone());
        if name.trim().is_empty() {
            anyhow::bail!("Invalid rule: a name or description is required");
        }
        let schedule = rule
            .schedule
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("always"))
            .map(str::to_string);
        Ok(CoreFirewallRule {
            id,
            name,
            enabled: rule.enabled,
            chain,
            action,
            source: any_or(&rule.source),
            destination: any_or(&rule.destination),
            protocol,
            sport: None,
            dport,
            interface_in,
            interface_out,
            comment: Some(rule.description.clone()).filter(|d| !d.is_empty()),
            log: rule.log,
            schedule,
            ip_version,
            icmp_type,
            gateway: rule
                .gateway
                .as_deref()
                .map(str::trim)
                .filter(|g| !g.is_empty())
                .map(str::to_string),
            either,
        })
    }

    /// Every `@group:NAME` an interface field names must exist.
    pub async fn check_groups(&self, fields: Vec<Option<String>>) -> anyhow::Result<()> {
        for f in fields.iter().flatten() {
            crate::ifgroups::check_field_in(self.store, f)
                .await
                .map_err(|e| match e {
                    patronus_core::Error::Config(m) => anyhow::anyhow!("{m}"),
                    e => anyhow::anyhow!("{e}"),
                })?;
        }
        Ok(())
    }

    /// Run the applier's own validation (injection-safe address, interface,
    /// family, alias and l4 checks) so a bad rule is a 400 before it is
    /// stored, and check the schedule exists.
    pub async fn check_rule(&self, core: &CoreFirewallRule) -> anyhow::Result<()> {
        self.check_groups(vec![core.interface_in.clone(), core.interface_out.clone()])
            .await?;
        let mut probe = core.clone();
        for f in [&mut probe.interface_in, &mut probe.interface_out] {
            probe_iface(f);
        }
        probe.enabled = true;
        crate::nftables::render_filter_rule(&probe, &self.alias_map().await?)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        if let Some(g) = &core.gateway {
            if !patronus_config::policy::policy_marks(self.store)
                .await
                .map_err(store_err)?
                .contains_key(g)
            {
                anyhow::bail!("Invalid rule: gateway {g:?} does not exist (Routing page)");
            }
            crate::nftables::render_policy_rule(&probe, &self.alias_map().await?, 1)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
        }
        if let Some(s) = &core.schedule {
            let all = schedule::load_schedules(self.store)
                .await
                .map_err(store_err)?;
            if !all.iter().any(|x| &x.name == s) {
                anyhow::bail!("Invalid rule: schedule {s:?} does not exist");
            }
        }
        Ok(())
    }

    pub fn core_to_view(r: &CoreFirewallRule, origin: RuleOrigin) -> FirewallRuleView {
        let protocol = r
            .protocol
            .as_ref()
            .map(|p| p.to_string())
            .unwrap_or_else(|| "any".into());
        let port = port_display(r.dport.as_ref());
        let source = r.source.clone().unwrap_or_else(|| "any".into());
        let destination = r.destination.clone().unwrap_or_else(|| "any".into());
        let direction = if r.either {
            "any"
        } else if r.chain == ChainType::Output
            || (r.chain == ChainType::Forward
                && r.interface_in.is_none()
                && r.interface_out.is_some())
        {
            "out"
        } else {
            "in"
        };
        let iface = if direction == "out" {
            r.interface_out.as_deref()
        } else {
            r.interface_in.as_deref().or(r.interface_out.as_deref())
        };
        let action = r.action.to_string();
        FirewallRuleView {
            id: r.id.unwrap_or(0) as u32,
            name: r.name.clone(),
            action: format!("{}{}", action[..1].to_uppercase(), &action[1..]),
            interface: iface.unwrap_or("any").to_string(),
            interface_out: r
                .interface_out
                .clone()
                .filter(|_| r.chain == ChainType::Forward && direction == "in")
                .unwrap_or_else(|| "any".into()),
            direction: direction.to_string(),
            protocol: protocol.clone(),
            source: source.clone(),
            destination: destination.clone(),
            port: port.clone(),
            description: r.comment.clone().unwrap_or_default(),
            enabled: r.enabled,
            chain: r.chain.to_string(),
            protocol_display: if protocol == "any" {
                "Any".into()
            } else {
                protocol.to_uppercase()
            },
            source_display: if source == "any" {
                "Any".into()
            } else {
                source
            },
            destination_display: format!(
                "{}:{}",
                if destination == "any" {
                    "Any"
                } else {
                    &destination
                },
                port
            ),
            port_display: port,
            interface_display: display_iface(iface),
            origin: origin.as_str().to_string(),
            log: r.log,
            schedule: r.schedule.clone().unwrap_or_default(),
            gateway: r.gateway.clone().unwrap_or_default(),
            ip_version: r
                .ip_version
                .map(|v| v.to_string())
                .unwrap_or_else(|| "any".into()),
            family_display: match r.ip_version {
                None => "IPv4 + IPv6",
                Some(IpVersion::V4) => "IPv4 only",
                Some(IpVersion::V6) => "IPv6 only",
            }
            .into(),
            icmp_type: r.icmp_type.clone().unwrap_or_else(|| "any".into()),
            // an ICMP rule that only covers IPv4 (made that way, or by an older version): the
            // page offers "also IPv6" (never done by itself: it would widen an accept rule)
            can_add_ipv6: r.protocol == Some(Protocol::Icmp)
                && r.ip_version == Some(IpVersion::V4)
                && !r.source.as_deref().is_some_and(|a| a.contains(':'))
                && !r.destination.as_deref().is_some_and(|a| a.contains(':')),
        }
    }

    pub fn nat_to_view(r: &CoreNatRule, origin: RuleOrigin) -> NatRuleView {
        let (rule_type, target, external) = match &r.nat_type {
            NatType::Masquerade => ("MASQUERADE", "masquerade".to_string(), String::new()),
            NatType::Snat { to_address } => ("SNAT", to_address.to_string(), String::new()),
            NatType::Dnat {
                to_address,
                to_port,
            } => (
                "DNAT",
                match (to_address, to_port) {
                    (std::net::IpAddr::V6(a), Some(p)) => format!("[{a}]:{p}"),
                    (a, Some(p)) => format!("{a}:{p}"),
                    (a, None) => a.to_string(),
                },
                String::new(),
            ),
            NatType::OneToOne { external, internal } => {
                ("1:1", internal.to_string(), external.to_string())
            }
            NatType::Npt { external, internal } => ("NPTv6", internal.clone(), external.clone()),
        };
        let iface = match &r.nat_type {
            NatType::Dnat { .. } | NatType::OneToOne { .. } | NatType::Npt { .. } => {
                r.interface_in.as_deref().or(r.interface_out.as_deref())
            }
            _ => r.interface_out.as_deref(),
        };
        NatRuleView {
            id: r.id.unwrap_or(0) as u32,
            name: r.name.clone(),
            rule_type: rule_type.to_string(),
            interface: display_iface(iface),
            interface_raw: iface.unwrap_or("any").to_string(),
            source: r.source.clone().unwrap_or_else(|| "any".into()),
            destination: r.destination.clone().unwrap_or_else(|| "any".into()),
            target,
            external_address: external,
            protocol: r
                .protocol
                .as_ref()
                .map(|p| p.to_string())
                .unwrap_or_else(|| "any".into()),
            external_port: port_display(r.dport.as_ref()),
            reflection: r.reflection,
            description: r.comment.clone().unwrap_or_else(|| r.name.clone()),
            enabled: r.enabled,
            origin: origin.as_str().to_string(),
        }
    }

    /// Create a rule that removes itself after `secs` seconds (None = it stays). The timer is
    /// kept by the store; the web service deletes the rule when the time has come.
    pub async fn add_rule_expiring(
        &self,
        rule: FirewallRule,
        secs: Option<i64>,
    ) -> anyhow::Result<(u32, Option<i64>)> {
        let id = self.add_rule(rule).await?;
        let mut at = None;
        if let Some(secs) = secs {
            let t = chrono::Utc::now().timestamp() + secs;
            if let Err(e) = crate::expiry::set(self.store, u64::from(id), Some(t)).await {
                tracing::warn!("rule {id}: could not set its expiry: {e}");
            } else {
                at = Some(t);
            }
        }
        Ok((id, at))
    }

    /// Set (or, with `None`, clear) the time a rule removes itself. Returns that time.
    pub async fn set_expiry(&self, id: u32, secs: Option<i64>) -> anyhow::Result<Option<i64>> {
        if self.get_rule(id).await?.is_none() {
            anyhow::bail!("Rule {id} not found");
        }
        let at = secs.map(|s| chrono::Utc::now().timestamp() + s);
        self.store
            .snapshot(self.actor, &format!("set expiry of firewall rule {id}"))
            .await
            .map_err(store_err)?;
        crate::expiry::set(self.store, u64::from(id), at)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(at)
    }

    /// Every rule as JSON with the time it removes itself (`expires_at`, `expires_in`), if any.
    pub async fn list_rules_json(&self) -> anyhow::Result<Vec<serde_json::Value>> {
        let rules = self.list_rules().await?;
        let list = rules
            .iter()
            .map(|r| serde_json::to_value(r).unwrap_or_default())
            .collect();
        Ok(crate::expiry::annotate(
            list,
            &crate::expiry::all(self.store).await,
            chrono::Utc::now().timestamp(),
        ))
    }

    pub async fn list_rules(&self) -> anyhow::Result<Vec<FirewallRuleView>> {
        // the anti-lockout rule shows the ports it really opens (SSH and
        // the web UI listeners), as the applier renders it
        let ssh = patronus_config::defaults::ssh_port(self.store).await;
        let web = patronus_config::webui::resolve(Some(self.store)).await;
        Ok(self
            .store
            .load_firewall_rules_with_origin()
            .await
            .map_err(store_err)?
            .into_iter()
            .map(|(mut r, o)| {
                patronus_config::defaults::follow_ssh_port(&mut r, o, ssh);
                patronus_config::webui::follow_web_ports(&mut r, o, &web);
                patronus_config::mgmt::follow_upstream_ports(&mut r, o, ssh, &web);
                Self::core_to_view(&r, o)
            })
            .collect())
    }

    pub async fn get_rule(&self, id: u32) -> anyhow::Result<Option<FirewallRuleView>> {
        Ok(self
            .store
            .get_firewall_rule(id as u64)
            .await
            .map_err(store_err)?
            .map(|(r, o)| Self::core_to_view(&r, o)))
    }

    async fn order_ids(&self) -> anyhow::Result<Vec<u64>> {
        Ok(self
            .store
            .firewall_rule_order()
            .await
            .map_err(store_err)?
            .into_iter()
            .filter(|(_, o)| *o != RuleOrigin::System)
            .map(|(i, _)| i)
            .collect())
    }

    pub async fn add_rule(&self, rule: FirewallRule) -> anyhow::Result<u32> {
        let core = Self::rule_to_core(None, &rule)?;
        self.check_rule(&core).await?;
        self.snapshot(format!("create firewall rule {}", core.name))
            .await?;
        let id = self
            .store
            .save_firewall_rule(&core)
            .await
            .map_err(store_err)? as u64;
        // optional explicit placement: before another rule
        if let Some(before) = rule.before {
            let mut ids = self.order_ids().await?;
            ids.retain(|i| *i != id);
            let at = ids.iter().position(|i| *i == before as u64).ok_or_else(|| {
                anyhow::anyhow!("Invalid placement: rule {before} is not a movable rule")
            });
            match at {
                Ok(at) => {
                    ids.insert(at, id);
                    self.store
                        .set_firewall_rule_order(&ids)
                        .await
                        .map_err(store_err)?;
                }
                Err(e) => {
                    let _ = self.store.delete_firewall_rule(id).await;
                    return Err(e);
                }
            }
        }
        if let Err(e) = self.push().await {
            let _ = self.store.delete_firewall_rule(id).await;
            return Err(e);
        }
        self.audit(
            "create",
            "firewall_rule",
            &id.to_string(),
            serde_json::to_value(&core).unwrap_or_default(),
        )
        .await;
        Ok(id as u32)
    }

    /// Update a rule in the store and nftables together.
    pub async fn update_rule(&self, id: u32, rule: FirewallRule) -> anyhow::Result<()> {
        let core = Self::rule_to_core(Some(id as u64), &rule)?;
        let Some((old, _)) = self
            .store
            .get_firewall_rule(id as u64)
            .await
            .map_err(store_err)?
        else {
            anyhow::bail!("Rule {id} not found");
        };
        self.check_rule(&core).await?;
        self.snapshot(format!("update firewall rule {id} {}", old.name))
            .await?;
        self.store
            .update_firewall_rule(id as u64, &core)
            .await
            .map_err(store_err)?;
        if let Err(e) = self.push().await {
            let _ = self.store.update_firewall_rule(id as u64, &old).await;
            return Err(e);
        }
        self.audit(
            "update",
            "firewall_rule",
            &id.to_string(),
            serde_json::to_value(&core).unwrap_or_default(),
        )
        .await;
        Ok(())
    }

    pub async fn delete_rule(&self, id: u32) -> anyhow::Result<()> {
        let Some((old, origin)) = self
            .store
            .get_firewall_rule(id as u64)
            .await
            .map_err(store_err)?
        else {
            anyhow::bail!("Rule {id} not found");
        };
        if origin == RuleOrigin::System {
            anyhow::bail!(
                "Invalid request: rule {id} is a system rule (anti-lockout) and cannot be deleted"
            );
        }
        let order = self.order_ids().await?;
        self.snapshot(format!("delete firewall rule {id} {}", old.name))
            .await?;
        self.store
            .delete_firewall_rule(id as u64)
            .await
            .map_err(store_err)?;
        if let Err(e) = self.push().await {
            let _ = self.store.insert_firewall_rule(&old, origin).await;
            let _ = self.store.set_firewall_rule_order(&order).await;
            return Err(e);
        }
        self.audit(
            "delete",
            "firewall_rule",
            &id.to_string(),
            serde_json::Value::Null,
        )
        .await;
        Ok(())
    }

    /// Move a rule one step / to the top / to the bottom. System rules
    /// (anti-lockout) are pinned first: they can't be moved and nothing
    /// can be moved above them.
    pub async fn move_rule(&self, id: u32, dir: Move) -> anyhow::Result<()> {
        let ids = self.order_ids().await?;
        let Some(pos) = ids.iter().position(|i| *i == id as u64) else {
            match self
                .store
                .get_firewall_rule(id as u64)
                .await
                .map_err(store_err)?
            {
                Some((_, RuleOrigin::System)) => anyhow::bail!(
                    "Invalid request: rule {id} is a system rule (anti-lockout), pinned first"
                ),
                _ => anyhow::bail!("Rule {id} not found"),
            }
        };
        let mut new = ids.clone();
        let r = new.remove(pos);
        let to = match dir {
            Move::Up => pos.saturating_sub(1),
            Move::Down => (pos + 1).min(new.len()),
            Move::Top => 0,
            Move::Bottom => new.len(),
        };
        new.insert(to, r);
        if new == ids {
            return Ok(());
        }
        self.apply_order(&ids, &new, &format!("move firewall rule {id} {dir:?}"))
            .await
    }

    /// Set the full order of the movable (non-system) rules.
    pub async fn reorder(&self, new: Vec<u64>) -> anyhow::Result<()> {
        let ids = self.order_ids().await?;
        self.apply_order(&ids, &new, "reorder firewall rules").await
    }

    async fn apply_order(&self, old: &[u64], new: &[u64], what: &str) -> anyhow::Result<()> {
        self.snapshot(what.to_string()).await?;
        self.store
            .set_firewall_rule_order(new)
            .await
            .map_err(store_err)?;
        if let Err(e) = self.push().await {
            let _ = self.store.set_firewall_rule_order(old).await;
            return Err(e);
        }
        self.audit("reorder", "firewall_rule", "*", serde_json::json!(new))
            .await;
        Ok(())
    }

    /// Re-apply everything from the store.
    pub async fn apply_rules(&self) -> anyhow::Result<()> {
        self.push().await
    }

    pub async fn count_active_rules(&self) -> anyhow::Result<usize> {
        Ok(self
            .store
            .load_firewall_rules()
            .await
            .map_err(store_err)?
            .iter()
            .filter(|r| r.enabled)
            .count())
    }

    pub async fn list_nat_rules(&self) -> anyhow::Result<Vec<NatRuleView>> {
        Ok(self
            .store
            .load_nat_rules_with_origin()
            .await
            .map_err(store_err)?
            .iter()
            .map(|(r, o)| Self::nat_to_view(r, *o))
            .collect())
    }

    pub async fn get_nat_rule(&self, id: u32) -> anyhow::Result<Option<NatRuleView>> {
        Ok(self
            .store
            .get_nat_rule(id as u64)
            .await
            .map_err(store_err)?
            .map(|(r, o)| Self::nat_to_view(&r, o)))
    }

    pub async fn nat_to_core(
        &self,
        id: Option<u64>,
        rule: &NatRule,
    ) -> anyhow::Result<CoreNatRule> {
        let nat_type = parse_nat_type(
            &rule.rule_type,
            &rule.target,
            rule.external_address.as_deref(),
        )
        .map_err(|e| {
            let m = e.to_string();
            if m.starts_with("Invalid") {
                e
            } else {
                anyhow::anyhow!("Invalid NAT rule: {m}")
            }
        })?;
        let iface = interface_field(&rule.interface)?;
        let protocol = parse_protocol(rule.protocol.as_deref().unwrap_or(""))?;
        let dport = parse_ports(rule.external_port.as_deref().unwrap_or(""))?;
        if dport.is_some() && !matches!(protocol, Some(Protocol::Tcp | Protocol::Udp)) {
            anyhow::bail!("Invalid NAT rule: a port needs protocol tcp or udp");
        }
        let (interface_in, interface_out) = match &nat_type {
            NatType::Dnat { .. } => (iface, None),
            NatType::OneToOne { .. } | NatType::Npt { .. } => (iface.clone(), iface),
            _ => (None, iface),
        };
        if rule.reflection && !matches!(nat_type, NatType::Dnat { .. }) {
            anyhow::bail!("Invalid NAT rule: reflection applies to port forwards only");
        }
        if let NatType::Dnat {
            to_port: Some(_), ..
        } = nat_type
        {
            if dport.is_none() {
                anyhow::bail!("Invalid port forward: a target port needs an external port");
            }
        }
        let name = rule
            .name
            .clone()
            .filter(|n| !n.trim().is_empty())
            .unwrap_or_else(|| rule.description.clone());
        let core = CoreNatRule {
            id,
            name: if name.trim().is_empty() {
                format!("{} rule", rule.rule_type)
            } else {
                name
            },
            enabled: rule.enabled,
            nat_type,
            source: any_or(&rule.source),
            destination: any_or(&rule.destination),
            protocol,
            dport,
            interface_out,
            interface_in,
            reflection: rule.reflection,
            comment: Some(rule.description.clone()).filter(|d| !d.is_empty()),
        };
        self.check_groups(vec![core.interface_in.clone(), core.interface_out.clone()])
            .await?;
        let mut probe = core.clone();
        for f in [&mut probe.interface_in, &mut probe.interface_out] {
            probe_iface(f);
        }
        probe.enabled = true;
        crate::nftables::render_nat_rule(&probe, &self.alias_map().await?, &NatContext::default())
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(core)
    }

    pub async fn add_nat_rule(&self, rule: NatRule) -> anyhow::Result<u32> {
        let core = self.nat_to_core(None, &rule).await?;
        self.snapshot(format!("create NAT rule {}", core.name))
            .await?;
        let id = self.store.save_nat_rule(&core).await.map_err(store_err)? as u64;
        if let Err(e) = self.push().await {
            let _ = self.store.delete_nat_rule(id).await;
            return Err(e);
        }
        self.audit(
            "create",
            "nat_rule",
            &id.to_string(),
            serde_json::to_value(&core).unwrap_or_default(),
        )
        .await;
        Ok(id as u32)
    }

    pub async fn update_nat_rule(&self, id: u32, rule: NatRule) -> anyhow::Result<()> {
        let core = self.nat_to_core(Some(id as u64), &rule).await?;
        let Some((old, _)) = self
            .store
            .get_nat_rule(id as u64)
            .await
            .map_err(store_err)?
        else {
            anyhow::bail!("NAT rule {id} not found");
        };
        self.snapshot(format!("update NAT rule {id} {}", old.name))
            .await?;
        self.store
            .update_nat_rule(id as u64, &core)
            .await
            .map_err(store_err)?;
        if let Err(e) = self.push().await {
            let _ = self.store.update_nat_rule(id as u64, &old).await;
            return Err(e);
        }
        self.audit(
            "update",
            "nat_rule",
            &id.to_string(),
            serde_json::to_value(&core).unwrap_or_default(),
        )
        .await;
        Ok(())
    }

    pub async fn delete_nat_rule(&self, id: u32) -> anyhow::Result<()> {
        let Some((old, origin)) = self
            .store
            .get_nat_rule(id as u64)
            .await
            .map_err(store_err)?
        else {
            anyhow::bail!("NAT rule {id} not found");
        };
        if origin == RuleOrigin::System {
            anyhow::bail!("Invalid request: NAT rule {id} is a system rule and cannot be deleted");
        }
        // Every other edit records a revision; deleting a NAT rule did not,
        // so it could not be rolled back from the config history.
        self.snapshot(format!("delete NAT rule {id} {}", old.name))
            .await?;
        self.store
            .delete_nat_rule(id as u64)
            .await
            .map_err(store_err)?;
        if let Err(e) = self.push().await {
            let _ = self.store.insert_nat_rule(&old, origin).await;
            return Err(e);
        }
        self.audit(
            "delete",
            "nat_rule",
            &id.to_string(),
            serde_json::Value::Null,
        )
        .await;
        Ok(())
    }

    pub async fn outbound_mode(&self) -> anyhow::Result<OutboundNatMode> {
        outbound_nat_mode(self.store).await.map_err(store_err)
    }

    pub async fn set_outbound_mode(&self, mode: &str) -> anyhow::Result<()> {
        let mode = OutboundNatMode::parse(mode).map_err(store_err)?;
        let old = self.outbound_mode().await?;
        self.snapshot(format!("set outbound NAT mode {}", mode.as_str()))
            .await?;
        set_outbound_nat_mode(self.store, mode)
            .await
            .map_err(store_err)?;
        if let Err(e) = self.push().await {
            let _ = set_outbound_nat_mode(self.store, old).await;
            return Err(e);
        }
        self.audit(
            "update",
            "outbound_nat_mode",
            mode.as_str(),
            serde_json::Value::Null,
        )
        .await;
        Ok(())
    }

    /// Interfaces the automatic outbound NAT covers: the WAN role plus
    /// every interface an IPv4 gateway sits behind (Routing page).
    pub async fn auto_nat_interfaces(&self) -> anyhow::Result<Vec<String>> {
        crate::applier::auto_nat_devices(self.store)
            .await
            .map_err(store_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use patronus_config::applier::{ApplyReport, Phase};
    use std::sync::atomic::{AtomicBool, Ordering};

    #[derive(Default)]
    struct Fake {
        fail: AtomicBool,
    }

    #[async_trait::async_trait]
    impl Applier for Fake {
        fn name(&self) -> &'static str {
            "firewall"
        }
        fn phase(&self) -> Phase {
            Phase::Firewall
        }
        async fn apply(&self, _s: &ConfigStore) -> patronus_core::Result<ApplyReport> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(patronus_core::Error::Firewall("nft says no".into()));
            }
            Ok(ApplyReport::default())
        }
        async fn render(&self, _s: &ConfigStore) -> patronus_core::Result<String> {
            Ok(String::new())
        }
    }

    fn rule(name: &str, port: &str) -> FirewallRule {
        serde_json::from_value(serde_json::json!({
            "name": name, "action": "drop", "interface": "@lan", "chain": "forward",
            "protocol": "tcp", "port": port,
        }))
        .unwrap()
    }

    #[test]
    fn every_listed_value_is_accepted_by_the_parsers() {
        for a in ACTIONS {
            let mut r = rule("x", "80");
            r.action = a.to_string();
            RuleAdmin::rule_to_core(None, &r).unwrap();
        }
        for c in CHAINS {
            let mut r = rule("x", "80");
            r.chain = Some(c.to_string());
            RuleAdmin::rule_to_core(None, &r).unwrap();
        }
        for p in PROTOCOLS {
            parse_protocol(p).unwrap();
        }
        for v in IP_VERSIONS {
            parse_ip_version(Some(v)).unwrap();
        }
        for t in ICMP_TYPES {
            parse_icmp_type(Some(t)).unwrap();
        }
        for m in MOVES {
            Move::parse(m).unwrap();
        }
        for m in OUTBOUND_MODES {
            OutboundNatMode::parse(m).unwrap();
        }
        for t in NAT_TYPES {
            // a type the list offers must not be refused as unknown (its other fields may be)
            let e = parse_nat_type(t, "192.0.2.5", Some("203.0.113.5"));
            assert!(
                e.is_ok() || !e.unwrap_err().to_string().contains("Invalid NAT type"),
                "{t}"
            );
        }
        let mut r = rule("x", "80");
        r.direction = Some("bogus".into());
        r.action = "drop".into();
        assert!(RuleAdmin::rule_to_core(None, &r).is_err());
    }

    #[test]
    fn errors_name_the_allowed_values_from_the_lists() {
        assert_eq!(one_of(&["a", "b", "c"]), "a, b or c");
        assert_eq!(one_of(&["a"]), "a");
        let mut r = rule("x", "80");
        r.action = "bogus".into();
        let e = RuleAdmin::rule_to_core(None, &r).unwrap_err().to_string();
        assert!(e.contains("accept, drop or reject"), "{e}");
        assert!(parse_protocol("bogus")
            .unwrap_err()
            .to_string()
            .contains("tcp, udp, icmp or any"));
        assert!(Move::parse("bogus")
            .unwrap_err()
            .to_string()
            .contains("up, down, top, bottom"));
    }

    #[test]
    fn a_rule_body_with_a_field_we_do_not_know_is_refused_by_name() {
        let e = strict_rule(serde_json::json!({"action":"drop","interface":"any","dscp":"cs1"}))
            .unwrap_err();
        assert!(e.contains("dscp") && e.contains("not supported"), "{e}");
        let e = strict_rule(serde_json::json!({"action":"drop","interface":"any","dport":"1"}))
            .unwrap_err();
        assert!(e.contains("unknown field"), "{e}");
        assert!(strict_rule(serde_json::json!({"action":"drop","interface":"any"})).is_ok());
    }

    #[tokio::test]
    async fn add_edit_move_and_delete_go_through_the_store_and_say_no_when_the_load_fails() {
        let store = ConfigStore::open_in_memory().await.unwrap();
        let fake = Fake::default();
        let a = RuleAdmin::new(&store, &fake, "cli");
        let one = a.add_rule(rule("one", "80")).await.unwrap();
        let two = a.add_rule(rule("two", "81")).await.unwrap();
        let ids = |v: Vec<FirewallRuleView>| v.into_iter().map(|r| r.id).collect::<Vec<_>>();
        assert_eq!(ids(a.list_rules().await.unwrap()), vec![one, two]);

        // the editor's round trip: the stored rule, sent back as it is, changes nothing
        let view = a.get_rule(one).await.unwrap().unwrap();
        a.update_rule(one, view.to_spec()).await.unwrap();
        assert_eq!(a.get_rule(one).await.unwrap().unwrap().port, "80");
        let mut spec = view.to_spec();
        spec.port = "8080".into();
        a.update_rule(one, spec).await.unwrap();
        assert_eq!(a.get_rule(one).await.unwrap().unwrap().port, "8080");

        a.move_rule(two, Move::Top).await.unwrap();
        assert_eq!(ids(a.list_rules().await.unwrap()), vec![two, one]);
        a.reorder(vec![u64::from(one), u64::from(two)])
            .await
            .unwrap();
        assert_eq!(ids(a.list_rules().await.unwrap()), vec![one, two]);

        // a load that fails puts the store back
        fake.fail.store(true, Ordering::SeqCst);
        let e = a
            .add_rule(rule("three", "82"))
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("failed to apply"), "{e}");
        assert!(a.delete_rule(one).await.is_err());
        assert_eq!(ids(a.list_rules().await.unwrap()), vec![one, two]);
        fake.fail.store(false, Ordering::SeqCst);

        a.delete_rule(one).await.unwrap();
        assert_eq!(ids(a.list_rules().await.unwrap()), vec![two]);
        assert!(a
            .delete_rule(one)
            .await
            .unwrap_err()
            .to_string()
            .contains("not found"));
    }

    #[tokio::test]
    async fn a_rule_can_be_placed_before_another_and_can_expire() {
        let store = ConfigStore::open_in_memory().await.unwrap();
        let fake = Fake::default();
        let a = RuleAdmin::new(&store, &fake, "cli");
        let one = a.add_rule(rule("one", "80")).await.unwrap();
        let mut r = rule("two", "81");
        r.before = Some(one);
        let (two, at) = a.add_rule_expiring(r, Some(3600)).await.unwrap();
        let list = a.list_rules_json().await.unwrap();
        assert_eq!(list[0]["id"], two);
        assert_eq!(list[0]["expires_at"], at.unwrap());
        assert!(list[1].get("expires_at").is_none());
        // clear it again
        assert_eq!(a.set_expiry(two, None).await.unwrap(), None);
        assert!(a.list_rules_json().await.unwrap()[0]
            .get("expires_at")
            .is_none());
        assert!(a.set_expiry(999, Some(60)).await.is_err());
    }

    #[tokio::test]
    async fn nat_rules_and_the_outbound_mode() {
        let store = ConfigStore::open_in_memory().await.unwrap();
        let fake = Fake::default();
        let a = RuleAdmin::new(&store, &fake, "cli");
        let nat: NatRule = serde_json::from_value(serde_json::json!({
            "rule_type": "DNAT", "interface": "@wan", "target": "192.0.2.5:22",
            "protocol": "tcp", "external_port": "8022",
        }))
        .unwrap();
        let id = a.add_nat_rule(nat).await.unwrap();
        let v = a.get_nat_rule(id).await.unwrap().unwrap();
        assert_eq!(
            (v.rule_type.as_str(), v.target.as_str()),
            ("DNAT", "192.0.2.5:22")
        );
        a.delete_nat_rule(id).await.unwrap();
        assert!(a.list_nat_rules().await.unwrap().is_empty());
        a.set_outbound_mode("manual").await.unwrap();
        assert_eq!(a.outbound_mode().await.unwrap().as_str(), "manual");
        assert!(a.set_outbound_mode("bogus").await.is_err());
    }

    #[test]
    fn allow_above_builds_an_accept_rule_just_above_the_target() {
        let view = FirewallRuleView {
            id: 7,
            name: "block".into(),
            action: "Drop".into(),
            interface: "@lan".into(),
            protocol: "tcp".into(),
            source: "any".into(),
            destination: "any".into(),
            port: "any".into(),
            description: String::new(),
            enabled: true,
            chain: "forward".into(),
            protocol_display: String::new(),
            source_display: String::new(),
            destination_display: String::new(),
            port_display: String::new(),
            interface_display: String::new(),
            origin: "user".into(),
            interface_out: "any".into(),
            log: false,
            schedule: String::new(),
            ip_version: "any".into(),
            family_display: String::new(),
            icmp_type: "any".into(),
            can_add_ipv6: false,
            gateway: String::new(),
            direction: "in".into(),
        };
        let r = AllowAbove {
            above: 7,
            source: Some("192.0.2.5".into()),
            ..Default::default()
        }
        .rule(&view);
        assert_eq!(r.action, "accept");
        assert_eq!(r.before, Some(7));
        assert_eq!(r.chain.as_deref(), Some("forward"));
        assert_eq!(r.interface, "@lan");
        assert_eq!(r.name.as_deref(), Some("Allow 192.0.2.5 to any"));
    }
}
