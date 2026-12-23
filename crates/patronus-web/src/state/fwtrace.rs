//! `POST /api/firewall/trace`: which rule decides a connection, without
//! sending a packet. The engine is `patronus_firewall::trace`; this module
//! parses the request, picks the arrival interface, reads the live ruleset
//! and puts the rule's name and a plain sentence on the answer.

use crate::templates::{FirewallRule, NatRule};
use patronus_firewall::trace::{self, Env, Probe, Ruleset, SystemEnv, Trace};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::IpAddr;

#[derive(Debug, Deserialize)]
pub struct Request {
    pub src: String,
    pub dst: String,
    #[serde(default = "tcp")]
    pub proto: String,
    #[serde(default)]
    pub sport: Option<u16>,
    #[serde(default)]
    pub dport: Option<u16>,
    /// Arrival interface; `auto` / absent = the one that owns `src`'s subnet,
    /// `local` = traffic the router itself starts.
    #[serde(default, rename = "in")]
    pub iif: Option<String>,
    /// `live` (default) or `staged`.
    #[serde(default)]
    pub scope: Option<String>,
}

fn tcp() -> String {
    "tcp".into()
}

/// Name or address to an address (names come from `lookup`).
pub fn resolve(text: &str, lookup: &dyn Fn(&str) -> Option<IpAddr>) -> Result<IpAddr, String> {
    let t = text.trim();
    if let Ok(ip) = t.parse::<IpAddr>() {
        return Ok(ip);
    }
    lookup(t).ok_or_else(|| {
        format!("\"{t}\" is not an address and no device or alias of that name has one. Type an address such as 192.168.10.5.")
    })
}

pub fn proto_name(p: &str, v6: bool) -> Result<String, String> {
    let l = p.trim().to_ascii_lowercase();
    Ok(match l.as_str() {
        "tcp" | "udp" | "sctp" | "esp" | "ah" | "gre" => l,
        "icmp" | "ping" | "icmpv6" => (if v6 { "icmpv6" } else { "icmp" }).into(),
        other => {
            return Err(format!(
                "protocol \"{other}\" is not one of tcp, udp, icmp, esp, gre, sctp"
            ))
        }
    })
}

/// Plain sentence for a filter rule: "Block Kids to reach Home on tcp 25".
pub fn sentence(r: &FirewallRule) -> String {
    let verb = match r.action.to_ascii_lowercase().as_str() {
        "accept" | "allow" => "Allow",
        "drop" | "block" => "Block",
        "reject" => "Reject",
        _ => "Match",
    };
    let nice = |s: &str| {
        if s.is_empty() || s == "any" {
            "anything".to_string()
        } else {
            s.to_string()
        }
    };
    let mut s = format!(
        "{verb} {} to reach {}",
        nice(&r.source_display),
        nice(&r.destination_display)
    );
    let port = r.port_display.trim();
    let proto = r.protocol_display.trim();
    if !port.is_empty() && port != "any" {
        s.push_str(&format!(" on {proto} {port}").replace("  ", " "));
    } else if !proto.is_empty() && proto != "any" {
        s.push_str(&format!(" ({proto})"));
    }
    s
}

/// Run the trace over the given ruleset document.
pub fn run(
    doc: &Value,
    env: &dyn Env,
    req: &Request,
    lookup: &dyn Fn(&str) -> Option<IpAddr>,
    auto_iface: &dyn Fn(IpAddr) -> Option<String>,
    rules: &[FirewallRule],
    nat: &[NatRule],
) -> Result<Value, String> {
    let src = resolve(&req.src, lookup)?;
    let dst = resolve(&req.dst, lookup)?;
    if src.is_ipv6() != dst.is_ipv6() {
        return Err("The source and the destination must both be IPv4 or both IPv6.".into());
    }
    let proto = proto_name(&req.proto, dst.is_ipv6())?;
    if matches!(proto.as_str(), "tcp" | "udp" | "sctp") && req.dport.is_none() {
        return Err(format!("A {proto} connection needs a destination port."));
    }
    let iif = match req.iif.as_deref() {
        None | Some("auto") | Some("") => Some(auto_iface(src).ok_or_else(|| {
            format!("No interface of this router has a route to {src}. Name the arrival interface in \"in\".")
        })?),
        Some("local") => None,
        Some(i) => Some(i.to_string()),
    };
    let probe = Probe {
        src,
        dst,
        proto,
        sport: req.sport.or(Some(40000)),
        dport: req.dport,
        iif: iif.clone(),
        now: patronus_firewall::schedule::now(),
    };
    let rs = Ruleset::parse(doc);
    let t: Trace = trace::trace(&rs, env, &probe);
    let mut v = serde_json::to_value(&t).map_err(|e| e.to_string())?;
    // names and sentences for the rule that decided
    let by = &t.decided_by;
    let mut name = None;
    let mut sent = None;
    if let Some(id) = by.id {
        if let Some(r) = rules.iter().find(|r| u64::from(r.id) == id) {
            name = Some(r.name.clone());
            sent = Some(sentence(r));
        }
    } else if let Some(id) = by.nat_id {
        if let Some(r) = nat.iter().find(|r| u64::from(r.id) == id) {
            name = Some(r.name.clone());
        }
    }
    let kind = if by.kind == "none" {
        "none"
    } else {
        by.kind.as_str()
    };
    v["decided_by"]["kind"] = json!(kind);
    v["decided_by"]["name"] = json!(name);
    v["decided_by"]["sentence"] = json!(sent);
    v["in"] = json!(iif);
    v["src"] = json!(src.to_string());
    v["dst"] = json!(dst.to_string());
    Ok(v)
}

/// Live ruleset + real routing table.
pub fn run_live(
    req: &Request,
    lookup: &dyn Fn(&str) -> Option<IpAddr>,
    rules: &[FirewallRule],
    nat: &[NatRule],
) -> Result<Value, String> {
    let doc = patronus_firewall::hits::read_live()
        .map_err(|e| format!("Could not read the running firewall: {e}"))?;
    let env = SystemEnv;
    run(
        &doc,
        &env,
        req,
        lookup,
        &|ip| env.interface_towards(ip),
        rules,
        nat,
    )
}
