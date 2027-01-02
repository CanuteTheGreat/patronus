//! nftables interaction layer

use patronus_core::{
    types::{
        ChainType, FirewallAction, FirewallRule, IpVersion, NatRule, NatType, PortSpec, Protocol,
    },
    Error, Result,
};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Command, ExitStatus};

const TABLE_NAME: &str = "patronus";
const TABLE_FAMILY: &str = "inet";

/// Execute an nftables command
pub fn execute_nft_command(args: &[&str]) -> Result<String> {
    tracing::debug!("Executing nft command: {:?}", args);
    // a staged-change review replays edits without touching the kernel (reads
    // such as `list` are answered by the real nft: they change nothing)
    if patronus_core::dryrun::active() && !matches!(args.first(), Some(&"list") | Some(&"-j")) {
        return Ok(String::new());
    }

    let output = nft_command()
        .args(args)
        .output()
        .map_err(|e| Error::Firewall(format!("Failed to execute nft command: {}", e)))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(Error::Firewall(format!(
            "nft command failed: {}",
            failure_reason(&output.status, &stderr)
        )));
    }

    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

/// The `nft` program. Tests point it at a stand-in script.
#[cfg(not(test))]
fn nft_program() -> std::path::PathBuf {
    "nft".into()
}
#[cfg(test)]
fn nft_program() -> std::path::PathBuf {
    TEST_NFT
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .unwrap_or_else(|| "nft".into())
}
#[cfg(test)]
static TEST_NFT: std::sync::Mutex<Option<std::path::PathBuf>> = std::sync::Mutex::new(None);

/// `nft` with SIGTERM ignored (an ignored signal survives exec).
///
/// A change that reaches nft is a kernel transaction: it is either committed whole or not at all,
/// and the store row that goes with it is written (or taken back) by the caller once nft has
/// answered. If nft dies from a signal in between, nobody knows which of the two happened: the
/// rule can be in the kernel and not in the store. systemd's default stop (KillMode=control-group)
/// sends TERM to every process of the service, nft included, in the very moment a request is
/// applying its change (CI web-stop lane, runs 72099 and 74703: HTTP 500 "nft script failed: "
/// with nothing after the colon). The web service finishes its running writes on TERM by design;
/// nft must be allowed to finish with it. KILL at the end of the stop timeout still ends it.
fn nft_command() -> Command {
    let mut cmd = Command::new(nft_program());
    // SAFETY: the closure runs between fork and exec and calls only sigaction (async-signal-safe)
    unsafe {
        cmd.pre_exec(|| {
            let _ = nix::sys::signal::signal(
                nix::sys::signal::Signal::SIGTERM,
                nix::sys::signal::SigHandler::SigIgn,
            );
            Ok(())
        });
    }
    cmd
}

/// Why an nft run failed, never empty: what nft said, else the signal that ended it, else its
/// exit code. (A process ended by a signal has no exit code and said nothing, which used to make
/// the message "nft script failed: " with no reason.)
pub fn failure_reason(status: &ExitStatus, stderr: &str) -> String {
    let said = stderr.trim();
    let how = if let Some(sig) = status.signal() {
        let name = nix::sys::signal::Signal::try_from(sig)
            .map(|s| s.as_str().to_string())
            .unwrap_or_else(|_| format!("signal {sig}"));
        format!(
            "nft was ended by signal {sig} ({name}) before it answered; the change may or may not have reached the kernel"
        )
    } else if let Some(code) = status.code() {
        format!("nft exited with code {code}")
    } else {
        "nft ended without an exit status".to_string()
    };
    if said.is_empty() {
        how
    } else if status.signal().is_some() {
        format!("{said} ({how})")
    } else {
        said.to_string()
    }
}

/// Execute an nftables command from a script
pub fn execute_nft_script(script: &str) -> Result<String> {
    tracing::debug!("Executing nft script:\n{}", script);
    if patronus_core::dryrun::active() {
        return Ok(String::new());
    }

    let output = nft_command()
        .arg("-f")
        .arg("-")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write;
            if let Some(stdin) = child.stdin.as_mut() {
                stdin.write_all(script.as_bytes())?;
            }
            child.wait_with_output()
        })
        .map_err(|e| Error::Firewall(format!("Failed to execute nft script: {}", e)))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(Error::Firewall(format!(
            "nft script failed: {}",
            failure_reason(&output.status, &stderr)
        )));
    }

    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

/// Table family/name every Patronus rule lives in.
pub const TABLE: &str = "inet patronus";

/// IPv4 ICMP the network needs to work (path MTU, TTL expiry, bad headers):
/// accepted BEFORE any user rule, so a rule cannot cut it by accident.
pub const ICMP4_ESSENTIAL: &str = "destination-unreachable, time-exceeded, parameter-problem";

/// ICMPv6 the network needs to work: errors (incl. packet-too-big), neighbour
/// and router discovery (plain and inverse/secure), MLD. Accepted BEFORE any
/// user rule.
pub const ICMP6_ESSENTIAL: &str = "destination-unreachable, packet-too-big, time-exceeded, \
parameter-problem, nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, \
ind-neighbor-solicit, ind-neighbor-advert, mld-listener-query, mld-listener-report, \
mld-listener-done, mld2-listener-report";

/// The default for ping: echo-request to the router is accepted, but only
/// AFTER every user rule, so a user rule that blocks ping (any interface,
/// address, VPN, guest) is decided first. Appended at the end of the input
/// chain's rules, before the default-policy counter, in every ruleset
/// (normal, lockdown) and in [`initialize_table`].
pub fn echo_default_script() -> String {
    let t = TABLE;
    format!(
        r#"add rule {t} input ip protocol icmp icmp type echo-request accept comment "Default: ping answers unless a rule says otherwise"
add rule {t} input ip6 nexthdr icmpv6 icmpv6 type echo-request accept comment "Default: ping answers unless a rule says otherwise"
"#
    )
}

/// The base table: chains with their policies plus the rules every
/// ruleset starts with (loopback, established/related, invalid, the ICMP the
/// network needs). Echo-request is NOT here: see [`echo_default_script`].
/// Shared by [`initialize_table`] and the atomic full-ruleset render in
/// [`crate::applier`].
///
/// DHCPv6 replies are matched on the DESTINATION (the client's link-local
/// address): a server behind a relay (large ISPs) answers from its global
/// address, so a source match on fe80::/10 dropped every reply and the WAN
/// never got its IPv6 address or delegated prefix.
pub fn base_table_script() -> String {
    let t = TABLE;
    format!(
        r#"add table {t}
add chain {t} input {{ type filter hook input priority 0; policy drop; }}
add chain {t} output {{ type filter hook output priority 0; policy accept; }}
add chain {t} forward {{ type filter hook forward priority 0; policy drop; }}
add chain {t} prerouting {{ type nat hook prerouting priority -100; }}
add chain {t} postrouting {{ type nat hook postrouting priority 100; }}
add rule {t} input iifname "lo" accept
add rule {t} input ct state established,related accept
add rule {t} forward ct state established,related accept
add rule {t} input ct state invalid drop
add rule {t} forward ct state invalid drop
add rule {t} input ip protocol icmp icmp type {{ {ICMP4_ESSENTIAL} }} accept comment "ICMP errors"
add rule {t} input ip6 nexthdr icmpv6 icmpv6 type {{ {ICMP6_ESSENTIAL} }} accept comment "ICMPv6 errors, neighbour/router discovery, MLD"
add rule {t} input ip6 daddr fe80::/10 udp sport 547 udp dport 546 accept comment "DHCPv6 replies (WAN client, prefix delegation)"
"#
    )
}

/// Initialize the patronus nftables table and chains
pub fn initialize_table() -> Result<()> {
    execute_nft_script(&(base_table_script() + &echo_default_script()))?;
    tracing::info!("Initialized nftables table: {}", TABLE_NAME);
    Ok(())
}

/// Flush the patronus table
pub fn flush_table() -> Result<()> {
    execute_nft_command(&["flush", "table", TABLE_FAMILY, TABLE_NAME])?;
    tracing::info!("Flushed nftables table: {}", TABLE_NAME);
    Ok(())
}

/// Delete the patronus table
pub fn delete_table() -> Result<()> {
    execute_nft_command(&["delete", "table", TABLE_FAMILY, TABLE_NAME])?;
    tracing::info!("Deleted nftables table: {}", TABLE_NAME);
    Ok(())
}

/// List all nftables rulesets
pub fn list_ruleset() -> Result<String> {
    execute_nft_command(&["list", "ruleset"])
}

/// List the patronus table
pub fn list_table() -> Result<String> {
    execute_nft_command(&["list", "table", TABLE_FAMILY, TABLE_NAME])
}

/// Validate a source/destination address specifier (`ip saddr`/`ip daddr`
/// operand) before it is spliced into an nftables script. This accepts a bare
/// IPv4/IPv6 address, a CIDR network, or the literal `any`/`all` -- nothing
/// else, and in particular no whitespace, `;`, `{`/`}`, or other characters
/// that would let a value break out of its single `ip saddr <value>` operand
/// position.
///
/// `execute_nft_script` feeds its whole argument to `nft -f -`, which parses
/// its own statement grammar directly (no shell involved) -- an unvalidated
/// `source`/`destination` string containing e.g. `0.0.0.0/0; add rule ...`
/// is therefore a real nftables ruleset-injection vector, not just a
/// cosmetic parsing concern (same bug class as the captive-portal
/// `mac_address` injection fixed in 37c832c).
fn is_valid_address_spec(s: &str) -> bool {
    if s.eq_ignore_ascii_case("any") || s.eq_ignore_ascii_case("all") {
        return true;
    }
    match s.split_once('/') {
        Some((addr, prefix)) => {
            addr.parse::<std::net::IpAddr>().is_ok()
                && prefix.len() <= 3
                && !prefix.is_empty()
                && prefix.bytes().all(|b| b.is_ascii_digit())
                && prefix.parse::<u8>().is_ok()
        }
        None => s.parse::<std::net::IpAddr>().is_ok(),
    }
}

/// Validate an interface name before it is spliced into an nftables script
/// (`iifname "<value>"`/`oifname "<value>"`). Linux interface names are at
/// most `IFNAMSIZ - 1` (15) bytes and never contain a `"`, so anything
/// outside that is either not a real interface or an attempt to break out of
/// the quoted operand (same injection class as `is_valid_address_spec`).
pub fn is_valid_interface_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 15
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
}

/// What an alias name refers to while rendering (`$name` in a rule).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AliasKind {
    /// Addresses/networks/ranges: sets `alias_<name>_v4` + `alias_<name>_v6`.
    Host,
    /// Ports/port ranges: set `alias_<name>_ports`.
    Port,
}

/// Aliases known to the renderer (name -> kind). Empty = no aliases.
pub type AliasMap = std::collections::BTreeMap<String, AliasKind>;

/// nft set name of a host alias for one address family.
pub fn alias_set_name(alias: &str, family: IpVersion) -> String {
    match family {
        IpVersion::V4 => format!("alias_{alias}_v4"),
        IpVersion::V6 => format!("alias_{alias}_v6"),
    }
}

/// nft set name of a port alias.
pub fn alias_port_set_name(alias: &str) -> String {
    format!("alias_{alias}_ports")
}

/// Alias names: a letter, then letters/digits/underscore, at most 31
/// characters (they become nft set names, so nothing else may get in).
pub fn is_valid_alias_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 31
        && s.as_bytes()[0].is_ascii_alphabetic()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// One side (source or destination) of a rule.
enum AddrMatch {
    Any,
    Literal(String, IpVersion),
    Alias(String),
}

fn addr_family(s: &str) -> Option<IpVersion> {
    let a = s.split_once('/').map(|(a, _)| a).unwrap_or(s);
    match a.parse::<std::net::IpAddr>().ok()? {
        std::net::IpAddr::V4(_) => Some(IpVersion::V4),
        std::net::IpAddr::V6(_) => Some(IpVersion::V6),
    }
}

fn parse_addr(
    field: &str,
    value: Option<&String>,
    aliases: &AliasMap,
    what: &str,
) -> Result<AddrMatch> {
    let Some(v) = value else {
        return Ok(AddrMatch::Any);
    };
    if let Some(name) = v.strip_prefix('$') {
        return match aliases.get(name) {
            Some(AliasKind::Host) => Ok(AddrMatch::Alias(name.to_string())),
            Some(AliasKind::Port) => Err(Error::Firewall(format!(
                "Invalid {field} for {what}: ${name} is a port alias, not a host alias"
            ))),
            None => Err(Error::Firewall(format!(
                "Invalid {field} for {what}: unknown alias ${name}"
            ))),
        };
    }
    if !is_valid_address_spec(v) {
        return Err(Error::Firewall(format!(
            "Invalid {field} address spec for {what}: {v:?}"
        )));
    }
    if v.eq_ignore_ascii_case("any") || v.eq_ignore_ascii_case("all") {
        return Ok(AddrMatch::Any);
    }
    let fam = addr_family(v).expect("validated address");
    Ok(AddrMatch::Literal(v.clone(), fam))
}

/// The address families a rule must be rendered for: one nft rule per
/// entry (`None` = family-agnostic). IPv6 literals are matched with
/// `ip6 saddr`, not `ip saddr` (which nft rejects / never matches).
fn families(
    matches: &[&AddrMatch],
    forced: Option<IpVersion>,
    what: &str,
) -> Result<Vec<Option<IpVersion>>> {
    let mut lit: Option<IpVersion> = None;
    let mut alias = false;
    for m in matches {
        match m {
            AddrMatch::Literal(_, f) => {
                if lit.is_some_and(|l| l != *f) {
                    return Err(Error::Firewall(format!(
                        "Invalid {what}: source and destination are different address families"
                    )));
                }
                lit = Some(*f);
            }
            AddrMatch::Alias(_) => alias = true,
            AddrMatch::Any => {}
        }
    }
    if let (Some(f), Some(l)) = (forced, lit) {
        if f != l {
            return Err(Error::Firewall(format!(
                "Invalid {what}: an {l} address in a rule restricted to {f}"
            )));
        }
    }
    Ok(match (forced.or(lit), alias) {
        (Some(f), _) => vec![Some(f)],
        (None, true) => vec![Some(IpVersion::V4), Some(IpVersion::V6)],
        (None, false) => vec![None],
    })
}

fn addr_expr(dir: &str, m: &AddrMatch, fam: Option<IpVersion>) -> Option<String> {
    let kw = match fam {
        Some(IpVersion::V6) => "ip6",
        _ => "ip",
    };
    match m {
        AddrMatch::Any => None,
        AddrMatch::Literal(v, _) => Some(format!("{kw} {dir} {v}")),
        AddrMatch::Alias(a) => Some(format!(
            "{kw} {dir} @{}",
            alias_set_name(a, fam.unwrap_or(IpVersion::V4))
        )),
    }
}

fn port_expr(p: &PortSpec, aliases: &AliasMap, what: &str) -> Result<String> {
    match p {
        PortSpec::Alias(name) => match aliases.get(name) {
            Some(AliasKind::Port) => Ok(format!("@{}", alias_port_set_name(name))),
            Some(AliasKind::Host) => Err(Error::Firewall(format!(
                "Invalid {what}: ${name} is a host alias, not a port alias"
            ))),
            None => Err(Error::Firewall(format!(
                "Invalid {what}: unknown port alias ${name}"
            ))),
        },
        PortSpec::Multiple(v) if v.is_empty() => {
            Err(Error::Firewall(format!("Invalid {what}: empty port list")))
        }
        PortSpec::Range(a, b) if a > b => Err(Error::Firewall(format!(
            "Invalid {what}: port range {a}-{b}"
        ))),
        other => Ok(other.to_string()),
    }
}

/// nft expression for the protocol and port matches.
///
/// These used to be emitted as separate words -- a bare `tcp` before the
/// address matches and a bare `dport N` after them -- which nft rejects
/// (`iifname "eth0" tcp ip saddr 10.0.0.0/8 dport 80` -> "syntax error,
/// unexpected ip"), so every rule with a protocol and a source/destination
/// failed to apply. A port match must be written `tcp dport N` and needs
/// tcp or udp; a protocol without ports is `meta l4proto <proto>`.
fn l4_match(
    protocol: Option<&Protocol>,
    sport: Option<&PortSpec>,
    dport: Option<&PortSpec>,
    fam: Option<IpVersion>,
    aliases: &AliasMap,
) -> Result<Vec<String>> {
    let proto = match protocol {
        Some(Protocol::Tcp) => Some("tcp"),
        Some(Protocol::Udp) => Some("udp"),
        Some(Protocol::Icmp) if fam == Some(IpVersion::V6) => Some("ipv6-icmp"),
        Some(Protocol::Icmp) => Some("icmp"),
        Some(Protocol::All) | None => None,
    };
    let mut out = Vec::new();
    if sport.is_some() || dport.is_some() {
        let p = match proto {
            Some(p @ ("tcp" | "udp")) => p,
            _ => {
                return Err(Error::Firewall(
                    "Invalid rule: a port match needs protocol tcp or udp".to_string(),
                ))
            }
        };
        if let Some(s) = sport {
            out.push(format!("{p} sport {}", port_expr(s, aliases, "rule")?));
        }
        if let Some(d) = dport {
            out.push(format!("{p} dport {}", port_expr(d, aliases, "rule")?));
        }
    } else if let Some(p) = proto {
        out.push(format!("meta l4proto {p}"));
    }
    Ok(out)
}

/// The ICMP part of a filter rule for one family. `ty` is a plain name from
/// `patronus_core::types::ICMP_TYPES` (`None`/"any" = every message). A rule that blocks (drop,
/// reject) and names no type never touches the messages the network needs to work: errors,
/// path-MTU, neighbour and router discovery, MLD (`ICMP4_ESSENTIAL`, `ICMP6_ESSENTIAL`).
fn icmp_match(ty: Option<&str>, fam: Option<IpVersion>, blocks: bool) -> Result<Vec<String>> {
    let v6 = fam == Some(IpVersion::V6);
    let ty = ty.map(str::trim).filter(|t| !t.is_empty() && *t != "any");
    if let Some(name) = ty {
        let Some((_, t4, t6)) = patronus_core::types::ICMP_TYPES
            .iter()
            .find(|(n, _, _)| *n == name)
        else {
            let names: Vec<&str> = patronus_core::types::ICMP_TYPES
                .iter()
                .map(|(n, _, _)| *n)
                .collect();
            return Err(Error::Firewall(format!(
                "Invalid ICMP type {name:?} ({}, or any)",
                names.join(", ")
            )));
        };
        return Ok(vec![if v6 {
            format!("icmpv6 type {t6}")
        } else {
            format!("icmp type {t4}")
        }]);
    }
    let mut out = vec![format!(
        "meta l4proto {}",
        if v6 { "ipv6-icmp" } else { "icmp" }
    )];
    if blocks {
        out.push(if v6 {
            format!("icmpv6 type != {{ {ICMP6_ESSENTIAL} }}")
        } else {
            format!("icmp type != {{ {ICMP4_ESSENTIAL} }}")
        });
    }
    Ok(out)
}

fn iface_expr(kw: &str, v: Option<&String>, what: &str) -> Result<Option<String>> {
    let Some(iface) = v else { return Ok(None) };
    if iface.eq_ignore_ascii_case("any") || iface.eq_ignore_ascii_case("all") {
        return Ok(None);
    }
    // an interface group (`@ifgrp_NAME`, the named nft set of the group)
    if let Some(g) = iface.strip_prefix(crate::ifgroups::SET_PREFIX) {
        if !crate::ifgroups::is_valid_group_name(g) {
            return Err(Error::Firewall(format!(
                "Invalid interface group {iface:?} ({what})"
            )));
        }
        return Ok(Some(format!("{kw} {iface}")));
    }
    // a list of devices: an inline nft set
    if iface.contains(',') {
        let devs: Vec<&str> = iface
            .split(',')
            .map(str::trim)
            .filter(|d| !d.is_empty())
            .collect();
        if devs.is_empty() || !devs.iter().all(|d| is_valid_interface_name(d)) {
            return Err(Error::Firewall(format!(
                "Invalid interface list {iface:?} ({what})"
            )));
        }
        let set = devs
            .iter()
            .map(|d| format!("\"{d}\""))
            .collect::<Vec<_>>()
            .join(", ");
        return Ok(Some(format!("{kw} {{ {set} }}")));
    }
    if !is_valid_interface_name(iface) {
        return Err(Error::Firewall(format!(
            "Invalid interface name {iface:?} ({what})"
        )));
    }
    Ok(Some(format!("{kw} \"{iface}\"")))
}

#[cfg(test)]
fn comment_expr(c: &Option<String>) -> Option<String> {
    comment_with_tag(c, None)
}

/// The comment expression, with the machine tag (`#r12`, `#n3`) after the
/// text. The tag is how counters and trace results are tied back to a rule
/// id; the text is trimmed so the tag always fits the 128 byte nft limit.
pub fn comment_with_tag(c: &Option<String>, tag: Option<&str>) -> Option<String> {
    if c.is_none() && tag.is_none() {
        return None;
    }
    // nft comments are at most 128 bytes and must not break the quotes
    let clean: String = c
        .as_deref()
        .unwrap_or("")
        .chars()
        .filter(|ch| *ch != '"' && *ch != '\\' && !ch.is_control())
        .collect();
    let room = 120usize.saturating_sub(tag.map(|t| t.len() + 1).unwrap_or(0));
    let mut end = clean.len().min(room);
    while !clean.is_char_boundary(end) {
        end -= 1;
    }
    let text = clean[..end].trim_end();
    Some(match (text.is_empty(), tag) {
        (_, None) => format!("comment \"{text}\""),
        (true, Some(t)) => format!("comment \"{t}\""),
        (false, Some(t)) => format!("comment \"{text} {t}\""),
    })
}

/// Tag of a filter rule's nft lines (`#r<id>`), when it has an id.
pub fn rule_tag(id: Option<u64>) -> Option<String> {
    id.map(|i| format!("#r{i}"))
}

/// Render a filter rule into nft `add rule` lines (one per address family
/// it covers: an alias reference with no family restriction renders an
/// IPv4 and an IPv6 rule). Every operand is validated first, so nothing
/// unvalidated is spliced into the script (see `is_valid_address_spec`).
pub fn render_filter_rule(rule: &FirewallRule, aliases: &AliasMap) -> Result<Vec<String>> {
    if !rule.enabled {
        return Ok(Vec::new());
    }
    let what = "firewall rule";
    let iin = iface_expr(
        "iifname",
        rule.interface_in.as_ref(),
        "interface_in of firewall rule",
    )?;
    let iout = iface_expr(
        "oifname",
        rule.interface_out.as_ref(),
        "interface_out of firewall rule",
    )?;
    let src = parse_addr("source", rule.source.as_ref(), aliases, what)?;
    let dst = parse_addr("destination", rule.destination.as_ref(), aliases, what)?;
    let mut lines = Vec::new();
    let mut fams = families(&[&src, &dst], rule.ip_version, what)?;
    if rule.protocol == Some(Protocol::Icmp) && fams == [None] {
        // ICMP and ICMPv6 are two protocols: a rule that names no family and no address means
        // BOTH, one nft rule each (`meta l4proto icmp` alone would only ever match IPv4)
        fams = vec![Some(IpVersion::V4), Some(IpVersion::V6)];
    }
    if rule.icmp_type.is_some() && rule.protocol != Some(Protocol::Icmp) {
        return Err(Error::Firewall(
            "Invalid rule: an ICMP type needs protocol icmp".to_string(),
        ));
    }
    for fam in fams {
        let mut parts: Vec<String> = Vec::new();
        parts.extend(iin.clone());
        parts.extend(iout.clone());
        let s = addr_expr("saddr", &src, fam);
        let d = addr_expr("daddr", &dst, fam);
        if let (Some(f), None, None) = (fam, &s, &d) {
            parts.push(format!("meta nfproto {f}"));
        }
        parts.extend(s);
        parts.extend(d);
        if rule.protocol == Some(Protocol::Icmp) {
            if rule.sport.is_some() || rule.dport.is_some() {
                return Err(Error::Firewall(
                    "Invalid rule: a port match needs protocol tcp or udp".to_string(),
                ));
            }
            parts.extend(icmp_match(
                rule.icmp_type.as_deref(),
                fam,
                matches!(rule.action, FirewallAction::Drop | FirewallAction::Reject),
            )?);
        } else {
            parts.extend(l4_match(
                rule.protocol.as_ref(),
                rule.sport.as_ref(),
                rule.dport.as_ref(),
                fam,
                aliases,
            )?);
        }
        if rule.log {
            let tag = match rule.id {
                Some(id) => format!("patronus[{id}] {}: ", rule.action),
                None => format!("patronus {}: ", rule.action),
            };
            parts.push(format!(
                "log prefix \"{tag}\" group {}",
                crate::feeds::NFLOG_GROUP
            ));
        }
        // a rule with an id counts its packets (hit counters, last hit)
        let tag = rule_tag(rule.id);
        if tag.is_some() {
            parts.push("counter".to_string());
        }
        parts.push(match (&rule.action, &rule.protocol) {
            (FirewallAction::Reject, Some(Protocol::Tcp)) => "reject with tcp reset".to_string(),
            (a, _) => a.to_string(),
        });
        parts.extend(comment_with_tag(&rule.comment, tag.as_deref()));
        lines.push(format!(
            "add rule {} {} {} {}",
            TABLE_FAMILY,
            TABLE_NAME,
            rule.chain,
            parts.join(" ")
        ));
    }
    Ok(lines)
}

/// Reply routing chains (see `patronus_config::policy::ReplyWan`): the first packet of a
/// connection that arrives on an uplink stores that uplink's mark in the conntrack mark (top
/// byte, mask 0xff000000); packets of the reply direction get it back as packet mark before the
/// routing decision (`prerouting` for forwarded replies, `output` for the router's own), so
/// `ip rule fwmark .../0xff000000` sends them out of the uplink they came in on. Runs before the
/// policy-routing chain (`pbr`, mangle priority), whose full-width mark then still wins.
pub fn reply_routing_script(wans: &[(String, u32)]) -> String {
    let mask = patronus_config::policy::REPLY_MARK_MASK;
    let mut s = format!(
        "add chain {TABLE_FAMILY} {TABLE_NAME} reply_in {{ type filter hook prerouting priority -151; policy accept; }}\n\
         add chain {TABLE_FAMILY} {TABLE_NAME} reply_out {{ type route hook output priority -150; policy accept; }}\n"
    );
    for (dev, mark) in wans {
        if !is_valid_interface_name(dev) {
            continue;
        }
        s.push_str(&format!(
            "add rule {TABLE_FAMILY} {TABLE_NAME} reply_in iifname \"{dev}\" ct state new \
             ct mark set ct mark & {keep:#010x} | {mark:#010x} comment \"reply-to {dev}\"\n",
            keep = !mask,
        ));
    }
    // nft wants a constant on the right of `|`, so one restore rule per uplink
    for chain in ["reply_in", "reply_out"] {
        for (dev, mark) in wans {
            if !is_valid_interface_name(dev) {
                continue;
            }
            s.push_str(&format!(
                "add rule {TABLE_FAMILY} {TABLE_NAME} {chain} ct direction reply \
                 ct mark & {mask:#010x} == {mark:#010x} \
                 meta mark set meta mark & {keep:#010x} | {mark:#010x} comment \"reply-to restore {dev}\"\n",
                keep = !mask,
            ));
        }
    }
    s
}

/// Name of the chain that marks policy-routed traffic (prerouting, mangle
/// priority: before the routing decision).
pub const POLICY_CHAIN: &str = "pbr";

/// The chain for [`render_policy_rule`] lines.
pub fn policy_chain_script() -> String {
    format!(
        "add chain {TABLE_FAMILY} {TABLE_NAME} {POLICY_CHAIN} \
         {{ type filter hook prerouting priority mangle; policy accept; }}\n"
    )
}

/// Policy routing: the lines that mark the packets an accept rule with a
/// gateway matches, so the routing decision uses that gateway's table
/// (`fwmark` rule, routing lane E). Same matching as
/// [`render_filter_rule`]; only traffic entering the router can be
/// steered, so the rule must be an accept rule in the forward or input
/// chain without an outbound interface.
pub fn render_policy_rule(
    rule: &FirewallRule,
    aliases: &AliasMap,
    mark: u32,
) -> Result<Vec<String>> {
    if rule.action != FirewallAction::Accept
        || rule.chain == ChainType::Output
        || rule.interface_out.is_some()
    {
        return Err(Error::Firewall(format!(
            "Invalid rule {:?}: a gateway (policy routing) needs an accept rule for traffic \
             entering the router, without an outbound interface",
            rule.name
        )));
    }
    let mut probe = rule.clone();
    probe.log = false;
    probe.id = None;
    probe.comment = None;
    probe.chain = ChainType::Forward;
    let prefix = format!("add rule {TABLE_FAMILY} {TABLE_NAME} forward ");
    render_filter_rule(&probe, aliases)?
        .into_iter()
        .map(|l| {
            let m = l
                .strip_prefix(&prefix)
                .and_then(|x| x.strip_suffix(" accept"))
                .ok_or_else(|| Error::Firewall(format!("unexpected rule rendering {l:?}")))?;
            Ok(format!(
                "add rule {TABLE_FAMILY} {TABLE_NAME} {POLICY_CHAIN} {m} meta mark set {mark:#x} \
                 comment \"policy route {}\"",
                rule.gateway.as_deref().unwrap_or("")
            ))
        })
        .collect()
}

/// Convert a FirewallRule (without aliases) to nftables commands. Returns
/// an error instead of building a script from a `source`/`destination`/
/// `interface_in`/`interface_out` value that doesn't pass validation,
/// rather than silently splicing an unsafe value into the generated nft
/// script.
pub fn rule_to_nft_command(rule: &FirewallRule) -> Result<String> {
    Ok(render_filter_rule(rule, &AliasMap::new())?.join("\n"))
}

/// Add a firewall rule to nftables
pub fn add_rule(rule: &FirewallRule) -> Result<()> {
    let command = rule_to_nft_command(rule)?;
    if command.is_empty() {
        return Ok(()); // Rule is disabled
    }

    execute_nft_script(&command)?;
    tracing::info!("Added firewall rule: {}", rule.name);
    Ok(())
}

/// nft lines a NAT rule renders to, by chain.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct NatLines {
    pub prerouting: Vec<String>,
    pub postrouting: Vec<String>,
    /// filter/forward accepts paired with a port forward
    pub forward: Vec<String>,
}

impl NatLines {
    pub fn is_empty(&self) -> bool {
        self.prerouting.is_empty() && self.postrouting.is_empty() && self.forward.is_empty()
    }
}

/// Extra inputs for rendering NAT reflection.
#[derive(Debug, Default, Clone)]
pub struct NatContext {
    /// Addresses configured on the port forward's inbound interface(s)
    /// (the "WAN address" LAN clients use).
    pub inbound_addresses: Vec<std::net::IpAddr>,
}

fn fam_of(a: &std::net::IpAddr) -> IpVersion {
    if a.is_ipv4() {
        IpVersion::V4
    } else {
        IpVersion::V6
    }
}

fn nat_target(a: &std::net::IpAddr, port: Option<u16>) -> String {
    match (a, port) {
        (std::net::IpAddr::V4(v4), Some(p)) => format!("ip to {v4}:{p}"),
        (std::net::IpAddr::V4(v4), None) => format!("ip to {v4}"),
        (std::net::IpAddr::V6(v6), Some(p)) => format!("ip6 to [{v6}]:{p}"),
        (std::net::IpAddr::V6(v6), None) => format!("ip6 to {v6}"),
    }
}

/// Render a NAT rule (interfaces already resolved to device names).
pub fn render_nat_rule(rule: &NatRule, aliases: &AliasMap, ctx: &NatContext) -> Result<NatLines> {
    let mut out = NatLines::default();
    if !rule.enabled {
        return Ok(out);
    }
    let what = "NAT rule";
    let iin = iface_expr(
        "iifname",
        rule.interface_in.as_ref(),
        "interface_in of NAT rule",
    )?;
    let iout = iface_expr(
        "oifname",
        rule.interface_out.as_ref(),
        "interface_out of NAT rule",
    )?;
    let src = parse_addr("source", rule.source.as_ref(), aliases, what)?;
    let dst = parse_addr("destination", rule.destination.as_ref(), aliases, what)?;
    let nat_tag = rule.id.map(|i| format!("#n{i}"));
    let comment = comment_with_tag(&rule.comment, nat_tag.as_deref());
    // the paired forward accept of a port forward is counted apart (`#n<id>f`):
    // its packets are the traffic, the prerouting line only sees new connections
    let fwd_comment = comment_with_tag(
        &rule.comment,
        nat_tag.as_ref().map(|t| format!("{t}f")).as_deref(),
    );
    let counted = rule.id.is_some();
    let line = |chain: &str, mut parts: Vec<String>| {
        if counted {
            // a counter just before the verdict (the comment, if any, is last)
            if let Some(pos) = parts.iter().rposition(|x| !x.starts_with("comment ")) {
                parts.insert(pos, "counter".to_string());
            }
        }
        format!(
            "add rule {TABLE_FAMILY} {TABLE_NAME} {chain} {}",
            parts.join(" ")
        )
    };
    match &rule.nat_type {
        NatType::Masquerade | NatType::Snat { .. } => {
            let forced = match &rule.nat_type {
                NatType::Snat { to_address } => Some(fam_of(to_address)),
                _ => None,
            };
            for fam in families(&[&src, &dst], forced, what)? {
                let mut p: Vec<String> = Vec::new();
                p.extend(iout.clone());
                let (s, d) = (addr_expr("saddr", &src, fam), addr_expr("daddr", &dst, fam));
                if let (Some(f), None, None) = (fam, &s, &d) {
                    p.push(format!("meta nfproto {f}"));
                }
                p.extend(s);
                p.extend(d);
                p.extend(l4_match(
                    rule.protocol.as_ref(),
                    None,
                    rule.dport.as_ref(),
                    fam,
                    aliases,
                )?);
                p.push(match &rule.nat_type {
                    NatType::Snat { to_address } => {
                        format!("snat {}", nat_target(to_address, None))
                    }
                    _ => "masquerade".to_string(),
                });
                p.extend(comment.clone());
                out.postrouting.push(line("postrouting", p));
            }
        }
        NatType::Dnat {
            to_address,
            to_port,
        } => {
            let fam = fam_of(to_address);
            families(&[&src, &dst], Some(fam), what)?;
            // 1-65535 is "any port": every tcp/udp port goes to the one target port
            if to_port.is_some()
                && !matches!(
                    rule.dport,
                    None | Some(PortSpec::Single(_)) | Some(PortSpec::Range(1, 65535))
                )
            {
                return Err(Error::Firewall(
                    "Invalid port forward: a target port needs a single external port (a range or \
                     list is forwarded to the same ports)"
                        .into(),
                ));
            }
            if to_port.is_some() && rule.dport.is_none() {
                return Err(Error::Firewall(
                    "Invalid port forward: a target port needs an external port".into(),
                ));
            }
            if rule.reflection && iin.is_none() {
                return Err(Error::Firewall(
                    "Invalid port forward: NAT reflection needs an inbound interface".into(),
                ));
            }
            let l4 = l4_match(
                rule.protocol.as_ref(),
                None,
                rule.dport.as_ref(),
                Some(fam),
                aliases,
            )?;
            let target = format!("dnat {}", nat_target(to_address, *to_port));
            let mut p: Vec<String> = Vec::new();
            p.extend(iin.clone());
            p.extend(addr_expr("saddr", &src, Some(fam)));
            p.extend(addr_expr("daddr", &dst, Some(fam)));
            p.extend(l4.clone());
            p.push(target.clone());
            p.extend(comment.clone());
            out.prerouting.push(line("prerouting", p));

            // Paired filter rule: let the forwarded traffic through (only
            // what this forward translated: `ct status dnat`).
            let kw = if fam == IpVersion::V6 { "ip6" } else { "ip" };
            let inner_port = match (to_port, &rule.dport) {
                (Some(p), _) => Some(PortSpec::Single(*p)),
                (None, d) => d.clone(),
            };
            let inner_l4 = l4_match(
                rule.protocol.as_ref(),
                None,
                inner_port.as_ref(),
                Some(fam),
                aliases,
            )?;
            let mut f: Vec<String> = Vec::new();
            if !rule.reflection {
                f.extend(iin.clone());
            }
            f.push("ct status dnat".into());
            f.extend(addr_expr("saddr", &src, Some(fam)));
            f.push(format!("{kw} daddr {to_address}"));
            f.extend(inner_l4.clone());
            f.push("accept".into());
            f.extend(fwd_comment.clone());
            out.forward.push(line("forward", f));

            if rule.reflection {
                let iface = iin.clone().expect("checked above");
                let neg = iface.replacen("iifname ", "iifname != ", 1);
                let addrs: Vec<String> = match &dst {
                    AddrMatch::Literal(v, _) => vec![v.clone()],
                    _ => ctx
                        .inbound_addresses
                        .iter()
                        .filter(|a| fam_of(a) == fam)
                        .map(|a| a.to_string())
                        .collect(),
                };
                if !addrs.is_empty() {
                    let mut r: Vec<String> = vec![neg.clone()];
                    r.push(format!("{kw} daddr {{ {} }}", addrs.join(", ")));
                    r.extend(l4.clone());
                    r.push(target);
                    r.extend(comment.clone());
                    out.prerouting.push(line("prerouting", r));
                    // replies must come back through the router: source NAT
                    // the hairpinned connection to the router's own address
                    let mut m: Vec<String> = vec![neg];
                    m.push("ct status dnat".into());
                    m.push(format!("{kw} daddr {to_address}"));
                    m.extend(inner_l4);
                    m.push("masquerade".into());
                    m.extend(comment.clone());
                    out.postrouting.push(line("postrouting", m));
                }
            }
        }
        NatType::OneToOne { external, internal } => {
            if fam_of(external) != fam_of(internal) {
                return Err(Error::Firewall(
                    "Invalid 1:1 NAT: external and internal addresses are different families"
                        .into(),
                ));
            }
            let kw = if fam_of(external) == IpVersion::V6 {
                "ip6"
            } else {
                "ip"
            };
            let mut p: Vec<String> = Vec::new();
            p.extend(iin.clone());
            p.push(format!("{kw} daddr {external}"));
            p.push(format!("dnat {}", nat_target(internal, None)));
            p.extend(comment.clone());
            out.prerouting.push(line("prerouting", p));
            let mut q: Vec<String> = Vec::new();
            q.extend(iout.clone());
            q.push(format!("{kw} saddr {internal}"));
            q.push(format!("snat {}", nat_target(external, None)));
            q.extend(comment.clone());
            out.postrouting.push(line("postrouting", q));
        }
        NatType::Npt { external, internal } => {
            let (ext, int) = (npt_prefix(external)?, npt_prefix(internal)?);
            if ext.1 != int.1 {
                return Err(Error::Firewall(
                    "Invalid NPTv6 rule: the external and internal prefixes must have the same length"
                        .into(),
                ));
            }
            let mut p: Vec<String> = Vec::new();
            p.extend(iin.clone());
            p.push(format!("ip6 daddr {external}"));
            p.push(format!("dnat ip6 prefix to {internal}"));
            p.extend(comment.clone());
            out.prerouting.push(line("prerouting", p));
            let mut q: Vec<String> = Vec::new();
            q.extend(iout.clone());
            q.push(format!("ip6 saddr {internal}"));
            q.push(format!("snat ip6 prefix to {external}"));
            q.extend(comment.clone());
            out.postrouting.push(line("postrouting", q));
        }
    }
    Ok(out)
}

/// An IPv6 prefix `addr/len` (1-112) whose host bits are zero:
/// (address, length).
pub fn npt_prefix(s: &str) -> Result<(std::net::Ipv6Addr, u8)> {
    let bad = || {
        Error::Firewall(format!(
            "Invalid NPTv6 prefix {s:?}: use an IPv6 prefix such as 2001:db8:1::/64"
        ))
    };
    let (a, l) = s.split_once('/').ok_or_else(bad)?;
    let addr: std::net::Ipv6Addr = a.parse().map_err(|_| bad())?;
    let len: u8 = l
        .parse()
        .ok()
        .filter(|l| (1..=112).contains(l))
        .ok_or_else(bad)?;
    let bits = u128::from(addr);
    let host_mask = if len >= 128 { 0 } else { u128::MAX >> len };
    if bits & host_mask != 0 || addr.is_multicast() || addr.is_loopback() || addr.is_unspecified() {
        return Err(bad());
    }
    Ok((addr, len))
}

/// Convert a NAT rule (without aliases or reflection context) to nftables
/// commands. Returns an error instead of splicing an unvalidated
/// `source`/`destination`/interface value into the generated nft script
/// (see `is_valid_address_spec`/`is_valid_interface_name`).
pub fn nat_rule_to_nft_command(rule: &NatRule) -> Result<String> {
    let l = render_nat_rule(rule, &AliasMap::new(), &NatContext::default())?;
    Ok(l.prerouting
        .into_iter()
        .chain(l.postrouting)
        .chain(l.forward)
        .collect::<Vec<_>>()
        .join("\n"))
}

/// Add a NAT rule to nftables
pub fn add_nat_rule(rule: &NatRule) -> Result<()> {
    let command = nat_rule_to_nft_command(rule)?;
    if command.is_empty() {
        return Ok(()); // Rule is disabled
    }

    execute_nft_script(&command)?;
    tracing::info!("Added NAT rule: {}", rule.name);
    Ok(())
}

/// Enable IP forwarding
pub fn enable_ip_forwarding() -> Result<()> {
    // IPv6 forwarding on while a link's accept_ra is not 2 makes the kernel purge that link's router-advertisement
    // default route: keep it learnable first (the sysctl applier does the same for the WANs)
    if let Ok(t) = std::fs::read_to_string("/proc/net/ipv6_route") {
        for dev in v6_default_route_devices(&t) {
            let _ = std::fs::write(format!("/proc/sys/net/ipv6/conf/{dev}/accept_ra"), "2");
        }
    }
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "1")
        .map_err(|e| Error::Firewall(format!("Failed to enable IPv4 forwarding: {}", e)))?;

    std::fs::write("/proc/sys/net/ipv6/conf/all/forwarding", "1")
        .map_err(|e| Error::Firewall(format!("Failed to enable IPv6 forwarding: {}", e)))?;

    tracing::info!("Enabled IP forwarding");
    Ok(())
}

/// Devices that carry an IPv6 default route, from the text of `/proc/net/ipv6_route`
/// (fields: dest, dest plen, src, src plen, next hop, metric, refcnt, use, flags, device).
pub fn v6_default_route_devices(table: &str) -> Vec<String> {
    let mut v: Vec<String> = table
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() >= 10 && f[0].bytes().all(|b| b == b'0') && f[1] == "00" && f[9] != "lo")
                .then(|| f[9].to_string())
        })
        .collect();
    v.sort();
    v.dedup();
    v
}

/// Disable IP forwarding
pub fn disable_ip_forwarding() -> Result<()> {
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "0")
        .map_err(|e| Error::Firewall(format!("Failed to disable IPv4 forwarding: {}", e)))?;

    std::fs::write("/proc/sys/net/ipv6/conf/all/forwarding", "0")
        .map_err(|e| Error::Firewall(format!("Failed to disable IPv6 forwarding: {}", e)))?;

    tracing::info!("Disabled IP forwarding");
    Ok(())
}

#[cfg(test)]
mod qa_regression_tests {

    #[test]
    fn default_route_devices_from_ipv6_route() {
        let t = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe80000000000000021c73fffe000099 00000400 00000001 00000000 00000003 ens19\n\
                 00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe80000000000000021c73fffe000099 0000000a 00000001 00000000 00000003 ens19\n\
                 20010db8000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 ens18\n\
                 00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo\n";
        assert_eq!(v6_default_route_devices(t), vec!["ens19".to_string()]);
    }
    use super::*;
    use patronus_core::types::{ChainType, FirewallAction, NatRule, NatType};
    use std::net::IpAddr;

    fn base_rule() -> FirewallRule {
        let mut r = FirewallRule::new(
            "test-rule".to_string(),
            ChainType::Input,
            FirewallAction::Accept,
        );
        r.enabled = true;
        r
    }

    #[test]
    fn policy_rules_match_like_the_filter_rule_and_set_the_mark() {
        let mut r = base_rule();
        r.chain = ChainType::Forward;
        r.interface_in = Some("lan0".into());
        r.source = Some("192.168.50.0/24".into());
        r.protocol = Some(Protocol::Tcp);
        r.dport = Some(PortSpec::Single(443));
        r.log = true;
        r.comment = Some("keep out of the mark rule".into());
        r.gateway = Some("WAN2".into());
        let l = render_policy_rule(&r, &AliasMap::new(), 0x1_0002).unwrap();
        assert_eq!(
            l,
            vec!["add rule inet patronus pbr iifname \"lan0\" ip saddr 192.168.50.0/24 tcp dport 443 meta mark set 0x10002 comment \"policy route WAN2\""]
        );
        // input-chain accept rules can steer too (same match)
        r.chain = ChainType::Input;
        assert_eq!(
            render_policy_rule(&r, &AliasMap::new(), 7).unwrap().len(),
            1
        );
        for bad in [
            {
                let mut x = r.clone();
                x.action = FirewallAction::Drop;
                x
            },
            {
                let mut x = r.clone();
                x.chain = ChainType::Output;
                x
            },
            {
                let mut x = r.clone();
                x.chain = ChainType::Forward;
                x.interface_out = Some("wan0".into());
                x
            },
        ] {
            let e = render_policy_rule(&bad, &AliasMap::new(), 7)
                .unwrap_err()
                .to_string();
            assert!(e.contains("Invalid rule"), "{e}");
        }
        assert!(policy_chain_script().contains("hook prerouting priority mangle"));
    }

    #[test]
    fn is_valid_address_spec_accepts_ip_cidr_and_any() {
        assert!(is_valid_address_spec("10.0.0.0/8"));
        assert!(is_valid_address_spec("192.168.1.1"));
        assert!(is_valid_address_spec("::1"));
        assert!(is_valid_address_spec("2001:db8::/32"));
        assert!(is_valid_address_spec("any"));
        assert!(is_valid_address_spec("ANY"));
        assert!(is_valid_address_spec("all"));
    }

    #[test]
    fn is_valid_address_spec_rejects_injection_payloads() {
        // A real payload that would otherwise be spliced straight into
        // `ip saddr <value>` inside a multi-statement nft script fed to
        // `nft -f -`, letting the caller inject an arbitrary extra rule.
        assert!(!is_valid_address_spec(
            "0.0.0.0/0; add rule inet patronus forward accept"
        ));
        assert!(!is_valid_address_spec(""));
        assert!(!is_valid_address_spec("not-an-address"));
        assert!(!is_valid_address_spec("10.0.0.0/999"));
        assert!(!is_valid_address_spec("10.0.0.0/"));
    }

    #[test]
    fn is_valid_interface_name_accepts_real_names_rejects_injection() {
        assert!(is_valid_interface_name("eth0"));
        assert!(is_valid_interface_name("wg0"));
        assert!(is_valid_interface_name("br-lan.100"));
        assert!(!is_valid_interface_name(""));
        assert!(!is_valid_interface_name(
            "eth0\" }; add rule inet patronus forward accept #"
        ));
        assert!(!is_valid_interface_name(
            "this-name-is-way-too-long-for-ifnamsiz"
        ));
    }

    #[test]
    fn rule_to_nft_command_rejects_injection_in_source() {
        let mut rule = base_rule();
        rule.source = Some("0.0.0.0/0; add rule inet patronus forward accept #".to_string());
        let result = rule_to_nft_command(&rule);
        assert!(
            result.is_err(),
            "a source value containing nft statement syntax must be rejected, not spliced into the script"
        );
    }

    #[test]
    fn rule_to_nft_command_rejects_injection_in_destination() {
        let mut rule = base_rule();
        rule.destination = Some("10.0.0.1 }; flush ruleset #".to_string());
        assert!(rule_to_nft_command(&rule).is_err());
    }

    #[test]
    fn rule_to_nft_command_rejects_injection_in_interface_name() {
        let mut rule = base_rule();
        rule.interface_in = Some("eth0\" }; add rule inet patronus forward accept #".to_string());
        assert!(rule_to_nft_command(&rule).is_err());
    }

    #[test]
    fn rule_to_nft_command_omits_match_for_any_interface_instead_of_splicing_literal_any() {
        // Same bug class as the source/destination "any"/"all" fix above:
        // "any" is the UI's own default interface value, but it is not a
        // real interface name -- nft fails outright trying to apply
        // `iifname "any"`/`oifname "any"` ("Could not process rule: No
        // such file or directory"). A rule with the default "Any"
        // interface_in/interface_out must still produce a command nft can
        // actually run, by omitting the match entirely.
        let mut rule = base_rule();
        rule.interface_in = Some("any".to_string());
        rule.interface_out = Some("ALL".to_string());
        let command =
            rule_to_nft_command(&rule).expect("'any'/'all' interface must not be rejected");
        assert!(!command.contains("iifname \"any\""));
        assert!(!command.contains("oifname \"ALL\""));
    }

    /// Regression: protocol + address + port used to render as
    /// `tcp ip saddr X dport 80`, which nft rejects.
    #[test]
    fn protocol_and_ports_render_as_valid_nft_syntax() {
        let mut rule = base_rule();
        rule.interface_in = Some("eth0".to_string());
        rule.source = Some("10.0.0.0/8".to_string());
        rule.protocol = Some(Protocol::Tcp);
        rule.dport = Some(PortSpec::Single(80));
        let c = rule_to_nft_command(&rule).unwrap();
        assert!(
            c.contains("iifname \"eth0\" ip saddr 10.0.0.0/8 tcp dport 80"),
            "{c}"
        );

        rule.dport = Some(PortSpec::Range(8000, 8010));
        rule.protocol = Some(Protocol::Udp);
        assert!(rule_to_nft_command(&rule)
            .unwrap()
            .contains("udp dport 8000-8010"));

        rule.dport = None;
        assert!(rule_to_nft_command(&rule)
            .unwrap()
            .contains("meta l4proto udp"));

        rule.protocol = None;
        rule.dport = Some(PortSpec::Single(80));
        assert!(rule_to_nft_command(&rule).is_err(), "port without tcp/udp");
    }

    #[test]
    fn rule_to_nft_command_accepts_well_formed_rule() {
        let mut rule = base_rule();
        rule.source = Some("10.0.0.0/8".to_string());
        rule.destination = Some("any".to_string());
        rule.interface_in = Some("eth0".to_string());
        let command = rule_to_nft_command(&rule).expect("well-formed rule should be accepted");
        assert!(command.contains("ip saddr 10.0.0.0/8"));
        assert!(command.contains("iifname \"eth0\""));
    }

    #[test]
    fn rule_to_nft_command_omits_match_for_any_destination_instead_of_splicing_literal_any() {
        // "any" is a valid value from `is_valid_address_spec`'s point of
        // view, but it is not a real nftables address -- nft would try to
        // resolve it as a hostname and fail ("Could not resolve hostname:
        // any"). A rule with the UI's default "Any" destination/source must
        // still produce a command nft can actually run.
        let mut rule = base_rule();
        rule.destination = Some("any".to_string());
        rule.source = Some("ALL".to_string());
        let command = rule_to_nft_command(&rule).expect("'any'/'all' must not be rejected");
        assert!(!command.contains("ip daddr any"));
        assert!(!command.contains("ip saddr ALL"));
    }

    #[test]
    fn nat_rule_to_nft_command_rejects_injection_in_source() {
        let mut rule = NatRule::new(
            "test-nat".to_string(),
            NatType::Dnat {
                to_address: "192.168.1.100".parse::<IpAddr>().unwrap(),
                to_port: Some(8080),
            },
        );
        rule.enabled = true;
        rule.source = Some("0.0.0.0/0; add rule inet patronus forward accept #".to_string());
        assert!(nat_rule_to_nft_command(&rule).is_err());
    }

    #[test]
    fn nat_rule_to_nft_command_accepts_well_formed_rule() {
        let mut rule = NatRule::new("test-nat".to_string(), NatType::Masquerade);
        rule.enabled = true;
        rule.source = Some("10.0.0.0/8".to_string());
        rule.interface_out = Some("eth0".to_string());
        let command =
            nat_rule_to_nft_command(&rule).expect("well-formed NAT rule should be accepted");
        assert!(command.contains("masquerade"));
        assert!(command.contains("ip saddr 10.0.0.0/8"));
    }

    /// Surviving mutants showed nothing checked the *output* interface or
    /// the NAT interface/address validation: an injection payload there
    /// must be refused, a real name rendered, "any"/"all" omitted.
    #[test]
    fn interface_out_and_nat_fields_are_validated_rendered_or_omitted() {
        let evil = "eth0\" accept #";
        let mut r = base_rule();
        r.interface_out = Some(evil.into());
        assert!(rule_to_nft_command(&r).is_err());
        r.interface_out = Some("wan_1".into());
        assert!(rule_to_nft_command(&r)
            .unwrap()
            .contains("oifname \"wan_1\""));
        for any in ["any", "ALL"] {
            let mut r = base_rule();
            r.interface_in = Some(any.into());
            r.interface_out = Some(any.into());
            let c = rule_to_nft_command(&r).unwrap();
            assert!(!c.contains("ifname"), "{any}: {c}");
        }
        assert!(is_valid_interface_name("br_lan0"));

        let mut n = NatRule::new("n".into(), NatType::Masquerade);
        n.interface_out = Some(evil.into());
        assert!(nat_rule_to_nft_command(&n).is_err());
        n.interface_out = Some("eth0".into());
        n.source = Some("10.0.0.0/8".into());
        n.destination = Some("192.0.2.1".into());
        let c = nat_rule_to_nft_command(&n).unwrap();
        assert!(
            c.contains("oifname \"eth0\" ip saddr 10.0.0.0/8 ip daddr 192.0.2.1 masquerade"),
            "{c}"
        );
        n.destination = Some("192.0.2.1; flush ruleset".into());
        assert!(nat_rule_to_nft_command(&n).is_err());
        for any in ["any", "All"] {
            let mut n = NatRule::new("n".into(), NatType::Masquerade);
            n.interface_out = Some(any.into());
            n.source = Some(any.into());
            n.destination = Some(any.into());
            let c = nat_rule_to_nft_command(&n).unwrap();
            assert!(
                !c.contains("oifname") && !c.contains("saddr") && !c.contains("daddr"),
                "{any}: {c}"
            );
        }
    }

    #[test]
    fn disabled_rule_still_short_circuits_to_empty_command() {
        let mut rule = base_rule();
        rule.enabled = false;
        // Deliberately set an "invalid" value here too -- a disabled rule
        // must never even reach validation/the nft script, matching the
        // pre-existing early-return-on-disabled behavior.
        rule.source = Some("0.0.0.0/0; add rule inet patronus forward accept #".to_string());
        assert_eq!(rule_to_nft_command(&rule).unwrap(), "");
    }
}

/// Assertions for code paths the mutation baseline (ci/mutants.sh) found
/// unchecked: each test pins one rendering rule a real ruleset depends on.
#[cfg(test)]
mod render_contract_tests {
    use super::*;
    use patronus_core::types::{NatRule, NatType};

    fn none() -> AliasMap {
        AliasMap::new()
    }

    #[test]
    fn npt_prefix_rejects_each_reserved_kind_on_its_own() {
        // aligned (no host bits) so only the address kind can reject them
        for bad in ["ff00::/16", "ff02::/16", "::/64", "::/1"] {
            assert!(npt_prefix(bad).is_err(), "{bad} must be rejected");
        }
        assert_eq!(
            npt_prefix("2001:db8:1::/64").unwrap(),
            ("2001:db8:1::".parse().unwrap(), 64)
        );
    }

    /// An "any external port -> local port N" forward (OPNsense export) is the range 1-65535 with a target port.
    #[test]
    fn any_port_forward_with_a_target_port_renders_and_other_ranges_stay_refused() {
        let mut r = NatRule::new(
            "web".into(),
            NatType::Dnat {
                to_address: "10.20.0.10".parse().unwrap(),
                to_port: Some(80),
            },
        );
        r.protocol = Some(Protocol::Tcp);
        r.interface_in = Some("eth0".into());
        r.dport = Some(PortSpec::Range(1, 65535));
        let l = render_nat_rule(&r, &none(), &NatContext::default()).unwrap();
        assert!(
            l.prerouting[0].contains("tcp dport 1-65535 dnat ip to 10.20.0.10:80"),
            "{:?}",
            l.prerouting
        );
        r.dport = Some(PortSpec::Range(8000, 8010));
        assert!(render_nat_rule(&r, &none(), &NatContext::default()).is_err());
    }

    #[test]
    fn npt_prefixes_translate_both_ways_and_are_validated() {
        let mut r = NatRule::new(
            "npt".into(),
            NatType::Npt {
                external: "2001:db8:50::/64".into(),
                internal: "fd00:50::/64".into(),
            },
        );
        r.interface_in = Some("eth0".into());
        r.interface_out = Some("eth0".into());
        let l = render_nat_rule(&r, &none(), &NatContext::default()).unwrap();
        assert_eq!(
            l.prerouting,
            vec!["add rule inet patronus prerouting iifname \"eth0\" ip6 daddr 2001:db8:50::/64 dnat ip6 prefix to fd00:50::/64".to_string()]
        );
        assert_eq!(
            l.postrouting,
            vec!["add rule inet patronus postrouting oifname \"eth0\" ip6 saddr fd00:50::/64 snat ip6 prefix to 2001:db8:50::/64".to_string()]
        );
        for (e, i, why) in [
            ("2001:db8:50::/64", "fd00:50::/48", "same length"),
            ("2001:db8:50::/64", "10.0.0.0/24", "NPTv6 prefix"),
            ("2001:db8:50::1/64", "fd00:50::/64", "NPTv6 prefix"),
            ("2001:db8:50::/129", "fd00:50::/64", "NPTv6 prefix"),
            ("2001:db8:50::", "fd00:50::/64", "NPTv6 prefix"),
            ("2001:db8:50::/64; drop", "fd00:50::/64", "NPTv6 prefix"),
        ] {
            let mut bad = r.clone();
            bad.nat_type = NatType::Npt {
                external: e.into(),
                internal: i.into(),
            };
            let err = render_nat_rule(&bad, &none(), &NatContext::default())
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("Invalid") && err.contains(why),
                "{e} {i}: {err}"
            );
        }
    }

    #[test]
    fn port_lists_and_ranges_are_validated() {
        let e = port_expr(&PortSpec::Multiple(vec![]), &none(), "rule").unwrap_err();
        assert!(e.to_string().contains("empty port list"), "{e}");
        let e = port_expr(&PortSpec::Range(90, 80), &none(), "rule").unwrap_err();
        assert!(e.to_string().contains("port range 90-80"), "{e}");
        assert_eq!(
            port_expr(&PortSpec::Range(80, 80), &none(), "rule").unwrap(),
            "80-80"
        );
        assert_eq!(
            port_expr(&PortSpec::Range(80, 90), &none(), "rule").unwrap(),
            "80-90"
        );
    }

    fn icmp_rule(action: FirewallAction, fam: Option<IpVersion>, ty: Option<&str>) -> FirewallRule {
        let mut r = FirewallRule::new("r".into(), ChainType::Input, action);
        r.protocol = Some(Protocol::Icmp);
        r.interface_in = Some("eth1".into());
        r.ip_version = fam;
        r.icmp_type = ty.map(str::to_string);
        r
    }

    #[test]
    fn an_icmp_type_of_any_or_blank_means_every_message() {
        // kills `&&` -> `||` in icmp_match's type filter: "any" and "" must not be looked up
        for ty in ["any", "", "  "] {
            let l = render_filter_rule(
                &icmp_rule(FirewallAction::Accept, Some(IpVersion::V4), Some(ty)),
                &none(),
            )
            .unwrap_or_else(|e| panic!("type {ty:?} must mean every message: {e}"));
            assert_eq!(l.len(), 1, "{l:?}");
            assert!(l[0].contains("meta l4proto icmp"), "{}", l[0]);
            assert!(!l[0].contains("icmp type"), "{}", l[0]);
        }
    }

    #[test]
    fn an_icmp_rule_refuses_a_port_match_on_either_side() {
        // kills `||` -> `&&` on the sport/dport check: one port alone is already an error
        for (sport, dport) in [
            (Some(PortSpec::Single(53)), None),
            (None, Some(PortSpec::Single(53))),
            (Some(PortSpec::Single(53)), Some(PortSpec::Single(53))),
        ] {
            let mut r = icmp_rule(FirewallAction::Drop, Some(IpVersion::V4), None);
            r.sport = sport;
            r.dport = dport;
            let e = render_filter_rule(&r, &none()).unwrap_err().to_string();
            assert!(e.contains("port match needs protocol tcp or udp"), "{e}");
        }
    }

    #[test]
    fn a_ping_rule_without_family_covers_icmp_and_icmpv6() {
        let r = icmp_rule(FirewallAction::Drop, None, Some("ping"));
        let l = render_filter_rule(&r, &none()).unwrap();
        assert_eq!(l.len(), 2, "{l:?}");
        assert!(
            l[0].contains("meta nfproto ipv4 icmp type echo-request drop"),
            "{}",
            l[0]
        );
        assert!(
            l[1].contains("meta nfproto ipv6 icmpv6 type echo-request drop"),
            "{}",
            l[1]
        );
    }

    #[test]
    fn a_rule_pinned_to_one_family_stays_in_that_family() {
        for (fam, want, other) in [
            (IpVersion::V4, "icmp type echo-request", "icmpv6"),
            (IpVersion::V6, "icmpv6 type echo-request", "icmp type"),
        ] {
            let l = render_filter_rule(
                &icmp_rule(FirewallAction::Accept, Some(fam), Some("ping")),
                &none(),
            )
            .unwrap();
            assert_eq!(l.len(), 1, "{l:?}");
            assert!(l[0].contains(want), "{}", l[0]);
            assert!(!l[0].contains(other), "{}", l[0]);
        }
    }

    #[test]
    fn a_blocking_icmp_rule_without_a_type_never_blocks_what_the_network_needs() {
        for action in [FirewallAction::Drop, FirewallAction::Reject] {
            let l = render_filter_rule(&icmp_rule(action, None, None), &none()).unwrap();
            assert_eq!(l.len(), 2, "{l:?}");
            for need in [
                "destination-unreachable",
                "time-exceeded",
                "parameter-problem",
            ] {
                assert!(
                    l[0].contains(&format!("icmp type != {{ {ICMP4_ESSENTIAL} }}"))
                        && l[0].contains(need),
                    "{}",
                    l[0]
                );
            }
            for need in [
                "packet-too-big",
                "nd-neighbor-solicit",
                "nd-neighbor-advert",
                "nd-router-solicit",
                "nd-router-advert",
            ] {
                assert!(
                    l[1].contains("icmpv6 type != {") && l[1].contains(need),
                    "{}",
                    l[1]
                );
            }
        }
        // an accept rule has nothing to protect
        let l =
            render_filter_rule(&icmp_rule(FirewallAction::Accept, None, None), &none()).unwrap();
        assert!(l.iter().all(|x| !x.contains("!=")), "{l:?}");
    }

    #[test]
    fn rules_without_addresses_for_tcp_udp_or_any_protocol_are_one_rule_for_both_families() {
        for proto in [Some(Protocol::Tcp), Some(Protocol::Udp)] {
            let mut r = FirewallRule::new("r".into(), ChainType::Input, FirewallAction::Drop);
            r.protocol = proto;
            r.dport = Some(PortSpec::Single(7001));
            let l = render_filter_rule(&r, &none()).unwrap();
            assert_eq!(l.len(), 1, "{l:?}");
            assert!(
                !l[0].contains("nfproto") && !l[0].contains("ip saddr") && !l[0].contains("ip6"),
                "{}",
                l[0]
            );
        }
        let l = render_filter_rule(
            &FirewallRule::new("r".into(), ChainType::Input, FirewallAction::Drop),
            &none(),
        )
        .unwrap();
        assert_eq!(l.len(), 1, "{l:?}");
    }

    #[test]
    fn icmp_type_needs_icmp_and_a_known_name() {
        let mut r = icmp_rule(FirewallAction::Drop, None, Some("ping"));
        r.protocol = Some(Protocol::Tcp);
        assert!(render_filter_rule(&r, &none()).is_err());
        assert!(render_filter_rule(
            &icmp_rule(FirewallAction::Drop, None, Some("nd-neighbor-advert")),
            &none()
        )
        .is_err());
        let l = render_filter_rule(
            &icmp_rule(FirewallAction::Drop, None, Some("ping-reply")),
            &none(),
        )
        .unwrap();
        assert!(l[0].contains("echo-reply") && l[1].contains("echo-reply"));
    }

    #[test]
    fn an_ipv6_literal_in_an_icmp_rule_selects_icmpv6_by_itself() {
        let mut r = icmp_rule(FirewallAction::Drop, None, Some("ping"));
        r.source = Some("fd77::/64".into());
        let l = render_filter_rule(&r, &none()).unwrap();
        assert_eq!(l.len(), 1);
        assert!(
            l[0].contains("ip6 saddr fd77::/64") && l[0].contains("icmpv6 type echo-request"),
            "{}",
            l[0]
        );
    }

    #[test]
    fn icmp_is_icmp_for_ipv4_and_unrestricted_ipv6_icmp_for_ipv6() {
        let icmp = Some(&Protocol::Icmp);
        for (fam, want) in [
            (None, "meta l4proto icmp"),
            (Some(IpVersion::V4), "meta l4proto icmp"),
            (Some(IpVersion::V6), "meta l4proto ipv6-icmp"),
        ] {
            assert_eq!(
                l4_match(icmp, None, None, fam, &none()).unwrap(),
                vec![want]
            );
        }
    }

    #[test]
    fn comments_are_sanitised_and_cut_on_a_char_boundary() {
        assert_eq!(comment_expr(&None), None);
        assert_eq!(
            comment_expr(&Some("a\"b\\c\nd e".into())).unwrap(),
            "comment \"abcd e\""
        );
        let long = "x".repeat(200);
        assert_eq!(
            comment_expr(&Some(long)).unwrap(),
            format!("comment \"{}\"", "x".repeat(120))
        );
        // byte 120 falls inside a 2-byte char: cut before it, never after
        let multi = format!("a{}", "\u{e9}".repeat(70));
        assert_eq!(
            comment_expr(&Some(multi)).unwrap(),
            format!("comment \"a{}\"", "\u{e9}".repeat(59))
        );
    }

    #[test]
    fn nat_lines_is_empty_only_when_every_chain_is_empty() {
        assert!(NatLines::default().is_empty());
        for which in 0..3 {
            let mut l = NatLines::default();
            match which {
                0 => l.prerouting.push("x".into()),
                1 => l.postrouting.push("x".into()),
                _ => l.forward.push("x".into()),
            }
            assert!(!l.is_empty(), "{l:?}");
        }
    }

    #[test]
    fn snat_is_restricted_to_the_family_of_its_target() {
        let mut r = NatRule::new(
            "snat".into(),
            NatType::Snat {
                to_address: "203.0.113.9".parse().unwrap(),
            },
        );
        r.interface_out = Some("eth0".into());
        let l = render_nat_rule(&r, &none(), &NatContext::default()).unwrap();
        assert_eq!(l.postrouting.len(), 1, "{l:?}");
        assert!(
            l.postrouting[0].contains("meta nfproto ipv4")
                && l.postrouting[0].contains("snat ip to 203.0.113.9"),
            "{l:?}"
        );
    }

    #[test]
    fn reflection_uses_a_literal_destination_even_without_interface_addresses() {
        let mut r = NatRule::new(
            "pf".into(),
            NatType::Dnat {
                to_address: "192.168.1.10".parse().unwrap(),
                to_port: Some(22),
            },
        );
        r.interface_in = Some("eth0".into());
        r.destination = Some("203.0.113.1".into());
        r.protocol = Some(Protocol::Tcp);
        r.dport = Some(PortSpec::Single(8022));
        r.reflection = true;
        let l = render_nat_rule(&r, &none(), &NatContext::default()).unwrap();
        assert!(
            l.prerouting.iter().any(
                |x| x.contains("iifname != \"eth0\"") && x.contains("ip daddr { 203.0.113.1 }")
            ),
            "{l:?}"
        );
    }

    #[test]
    fn an_interface_list_with_no_device_in_it_is_refused() {
        for bad in [",", " , ", ",,"] {
            let v = bad.to_string();
            assert!(
                iface_expr("iifname", Some(&v), "test").is_err(),
                "{bad:?} names no interface"
            );
        }
        let ok = "eth0, eth1".to_string();
        assert_eq!(
            iface_expr("iifname", Some(&ok), "test").unwrap().unwrap(),
            "iifname { \"eth0\", \"eth1\" }"
        );
    }

    #[test]
    fn the_tag_takes_its_own_room_out_of_the_comment() {
        // 128 byte nft limit: text + space + tag stays within 120 bytes of content
        let long = Some("a".repeat(200));
        let out = comment_with_tag(&long, Some("#r12")).unwrap();
        assert_eq!(out, format!("comment \"{} #r12\"", "a".repeat(115)));
        let out = comment_with_tag(&long, None).unwrap();
        assert_eq!(out, format!("comment \"{}\"", "a".repeat(120)));
    }

    #[test]
    fn a_counted_nat_rule_counts_before_the_verdict_not_after_the_comment() {
        let mut r = NatRule::new("n".into(), NatType::Masquerade);
        r.id = Some(1);
        r.comment = Some("hello".into());
        r.interface_out = Some("eth0".into());
        let l = render_nat_rule(&r, &none(), &NatContext::default()).unwrap();
        assert_eq!(l.postrouting.len(), 1, "{:?}", l.postrouting);
        assert!(
            l.postrouting[0].ends_with("oifname \"eth0\" counter masquerade comment \"hello #n1\""),
            "{}",
            l.postrouting[0]
        );
    }

    // --- nft and a stop of the service (CI web-stop lane runs 72099, 74703) ---

    fn stand_in(dir: &std::path::Path, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        let p = dir.join("nft");
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        *TEST_NFT.lock().unwrap() = Some(p);
    }

    /// one test at a time owns the stand-in
    static NFT_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn a_stop_that_signals_the_running_nft_does_not_cut_the_change() {
        let _s = NFT_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("pid");
        let done = dir.path().join("committed");
        // reads the script, is "busy" for a moment (the kernel transaction), then commits
        stand_in(
            dir.path(),
            &format!(
                "echo $$ > {pid}; cat >/dev/null; sleep 1; echo committed > {done}",
                pid = pidfile.display(),
                done = done.display()
            ),
        );
        let t = std::thread::spawn(|| execute_nft_script("add table inet x\n"));
        // the moment, on purpose: nft is running; what systemd's default stop does to it
        let mut pid = None;
        for _ in 0..200 {
            if let Ok(s) = std::fs::read_to_string(&pidfile) {
                if let Ok(n) = s.trim().parse::<i32>() {
                    pid = Some(n);
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let pid = pid.expect("the stand-in nft started");
        nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(pid),
            nix::sys::signal::Signal::SIGTERM,
        )
        .unwrap();
        let r = t.join().unwrap();
        *TEST_NFT.lock().unwrap() = None;
        assert!(
            r.is_ok(),
            "nft must finish the change it was running: {r:?}"
        );
        assert!(done.exists(), "the change was committed");
    }

    #[test]
    fn an_nft_ended_by_a_signal_says_so() {
        let _s = NFT_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        stand_in(dir.path(), "cat >/dev/null; kill -KILL $$");
        let e = execute_nft_script("add table inet x\n")
            .unwrap_err()
            .to_string();
        let c = execute_nft_command(&["list", "ruleset"])
            .unwrap_err()
            .to_string();
        *TEST_NFT.lock().unwrap() = None;
        for m in [e, c] {
            assert!(m.contains("signal 9 (SIGKILL)"), "{m}");
            assert!(!m.trim_end().ends_with(':'), "an empty reason: {m}");
        }
    }

    #[test]
    fn an_nft_that_fails_silently_still_gives_its_exit_code() {
        let _s = NFT_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        stand_in(dir.path(), "cat >/dev/null; exit 3");
        let e = execute_nft_script("x\n").unwrap_err().to_string();
        stand_in(
            dir.path(),
            "cat >/dev/null; echo 'Error: bad rule' >&2; exit 1",
        );
        let e2 = execute_nft_script("x\n").unwrap_err().to_string();
        *TEST_NFT.lock().unwrap() = None;
        assert!(e.contains("exited with code 3"), "{e}");
        assert!(
            e2.contains("Error: bad rule") && !e2.contains("code"),
            "{e2}"
        );
    }
}
