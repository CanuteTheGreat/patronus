//! Custom DHCPv4 options per pool (gap SV-004): arbitrary option codes with a
//! typed value, named shortcuts for the options sites actually use (TFTP
//! server 66, boot file 67, WINS 44, domain search 119, classless static
//! routes 121) and vendor-encapsulated sub-options folded into option 43.
//!
//! Every option is reduced to `(code, bytes)` once ([`encode`]); both backends
//! then render those bytes (Kea `option-data` with `csv-format: false` and hex
//! data, dnsmasq `dhcp-option-force` with colon-hex or a one-byte number). The
//! rendered text contains only digits, `:` and hex letters, so no value can
//! inject a line or a JSON key into either configuration.

use crate::lan::invalid;
use patronus_core::Result;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::net::Ipv4Addr;

/// Most custom options one pool can carry.
pub const MAX_OPTIONS: usize = 32;
/// Longest value of one option (the DHCP length field is one byte).
pub const MAX_BYTES: usize = 255;

/// Codes the server or the pool's own fields manage, or that are protocol
/// plumbing: custom options may not set them.
pub const RESERVED: &[u16] = &[
    0, 1, 3, 6, 12, 15, 42, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 82, 255,
];

/// Named shortcuts: (name, code, type).
pub const SHORTCUTS: &[(&str, u16, &str)] = &[
    ("wins", 44, "ip-list"),
    ("tftp-server", 66, "string"),
    ("boot-file", 67, "string"),
    ("domain-search", 119, "domain-list"),
    ("classless-routes", 121, "routes"),
];

pub const TYPES: &[&str] = &[
    "ip",
    "ip-list",
    "string",
    "hex",
    "uint",
    "uint8",
    "uint16",
    "uint32",
    "domain-list",
    "routes",
];

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct DhcpOption {
    /// A shortcut name from [`SHORTCUTS`] (then code and type are implied).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Option code 1..=254 (sub-option code when `vendor`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<u16>,
    /// One of [`TYPES`]; default `string`.
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    pub value: String,
    /// A sub-option carried inside option 43 (vendor-encapsulated).
    #[serde(default)]
    pub vendor: bool,
}

fn bad(what: &str, why: &str) -> patronus_core::Error {
    invalid(format!("custom DHCP option {what}: {why}"))
}

fn ipv4(what: &str, s: &str) -> Result<Ipv4Addr> {
    s.trim()
        .parse()
        .map_err(|_| bad(what, &format!("{s:?} is not an IPv4 address")))
}

fn words(s: &str) -> Vec<&str> {
    s.split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .filter(|w| !w.is_empty())
        .collect()
}

fn domain_wire(what: &str, list: &str) -> Result<Vec<u8>> {
    let names = words(list);
    if names.is_empty() {
        return Err(bad(what, "needs at least one domain"));
    }
    let mut out = Vec::new();
    for n in names {
        let n = n.trim_end_matches('.');
        if n.is_empty() || n.len() > 253 {
            return Err(bad(what, "domain name length"));
        }
        for label in n.split('.') {
            let ok = !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                && !label.starts_with('-');
            if !ok {
                return Err(bad(what, &format!("{n:?} is not a valid domain name")));
            }
            out.push(label.len() as u8);
            out.extend(label.bytes());
        }
        out.push(0);
    }
    Ok(out)
}

fn routes_wire(what: &str, s: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut n = 0;
    for part in s
        .split([',', ';', '\n'])
        .map(str::trim)
        .filter(|p| !p.is_empty())
    {
        // "10.0.0.0/8 via 192.168.1.1" (the word "via" is optional)
        let f: Vec<&str> = part.split_whitespace().filter(|w| *w != "via").collect();
        let [net, gw] = f[..] else {
            return Err(bad(
                what,
                &format!("{part:?}: want \"10.0.0.0/8 via 192.168.1.1\""),
            ));
        };
        let (dest, len) = net
            .split_once('/')
            .ok_or_else(|| bad(what, &format!("{net:?} needs a /prefix")))?;
        let len: u8 = len
            .parse()
            .ok()
            .filter(|l| *l <= 32)
            .ok_or_else(|| bad(what, "prefix length 0 to 32"))?;
        let dest = ipv4(what, dest)?;
        let gw = ipv4(what, gw)?;
        out.push(len);
        out.extend(&dest.octets()[..(len as usize).div_ceil(8)]);
        out.extend(gw.octets());
        n += 1;
    }
    if n == 0 {
        return Err(bad(what, "needs at least one route"));
    }
    Ok(out)
}

fn hex_bytes(what: &str, s: &str) -> Result<Vec<u8>> {
    let h: String = s
        .chars()
        .filter(|c| !matches!(c, ':' | ' ' | '-'))
        .collect();
    let h = h.strip_prefix("0x").unwrap_or(&h);
    if h.is_empty() || !h.len().is_multiple_of(2) || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad(what, "hex needs an even number of hex digits"));
    }
    Ok((0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap_or(0))
        .collect())
}

fn value_bytes(what: &str, kind: &str, v: &str) -> Result<Vec<u8>> {
    let v = v.trim();
    if v.is_empty() {
        return Err(bad(what, "empty value"));
    }
    match kind {
        "ip" => Ok(ipv4(what, v)?.octets().to_vec()),
        "ip-list" => {
            let w = words(v);
            if w.is_empty() || w.len() > MAX_BYTES / 4 {
                return Err(bad(what, "1 to 63 addresses"));
            }
            let mut out = Vec::new();
            for a in w {
                out.extend(ipv4(what, a)?.octets());
            }
            Ok(out)
        }
        "string" => {
            if v.chars().any(|c| c.is_control()) {
                return Err(bad(what, "control characters (newlines) are not allowed"));
            }
            Ok(v.as_bytes().to_vec())
        }
        "hex" => hex_bytes(what, v),
        "uint" | "uint32" | "uint16" | "uint8" => {
            let n: u64 = v
                .parse()
                .map_err(|_| bad(what, &format!("{v:?} is not an unsigned number")))?;
            let width = match kind {
                "uint8" => 1,
                "uint16" => 2,
                _ => 4,
            };
            if n >= 1u64 << (8 * width) {
                return Err(bad(what, &format!("{n} does not fit {width} byte(s)")));
            }
            Ok(n.to_be_bytes()[8 - width..].to_vec())
        }
        "domain-list" => domain_wire(what, v),
        "routes" => routes_wire(what, v),
        other => Err(bad(what, &format!("unknown type {other:?}"))),
    }
}

impl DhcpOption {
    /// Check and normalize (name resolved to code + type), returning the wire bytes.
    pub fn check(&self) -> Result<(DhcpOption, Vec<u8>)> {
        let mut o = self.clone();
        o.name = o
            .name
            .map(|n| n.trim().to_ascii_lowercase())
            .filter(|n| !n.is_empty());
        if let Some(n) = &o.name {
            let Some((_, code, ty)) = SHORTCUTS.iter().find(|(s, _, _)| s == n) else {
                let names: Vec<&str> = SHORTCUTS.iter().map(|s| s.0).collect();
                return Err(bad(
                    n,
                    &format!("unknown name (known: {})", names.join(", ")),
                ));
            };
            if o.vendor {
                return Err(bad(n, "a named shortcut cannot be a vendor sub-option"));
            }
            if o.code.is_some_and(|c| c != *code) {
                return Err(bad(n, &format!("the code of {n} is {code}")));
            }
            if o.kind.as_deref().is_some_and(|k| k != *ty) {
                return Err(bad(n, &format!("the type of {n} is {ty}")));
            }
            o.code = Some(*code);
            o.kind = Some((*ty).to_string());
        }
        let Some(code) = o.code else {
            return Err(invalid("custom DHCP option needs a name or a code"));
        };
        let what = format!("{code}");
        if !(1..=254).contains(&code) {
            return Err(bad(&what, "code must be 1 to 254"));
        }
        if !o.vendor && RESERVED.contains(&code) {
            return Err(bad(
                &what,
                "is managed by the pool's own fields or the server",
            ));
        }
        let kind = o.kind.clone().unwrap_or_else(|| "string".into());
        if !TYPES.contains(&kind.as_str()) {
            return Err(bad(
                &what,
                &format!("unknown type {kind:?} (use {})", TYPES.join(", ")),
            ));
        }
        o.kind = Some(kind.clone());
        o.value = o.value.trim().to_string();
        let bytes = value_bytes(&what, &kind, &o.value)?;
        if bytes.is_empty() || bytes.len() > MAX_BYTES {
            return Err(bad(&what, "value must encode to 1 to 255 bytes"));
        }
        Ok((o, bytes))
    }
}

/// Validate a whole pool list; returns the normalized options.
pub fn validate(opts: &[DhcpOption]) -> Result<Vec<DhcpOption>> {
    if opts.len() > MAX_OPTIONS {
        return Err(invalid(format!(
            "at most {MAX_OPTIONS} custom DHCP options per pool"
        )));
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    let mut vendor_len = 0usize;
    let mut has43 = false;
    for o in opts {
        let (n, bytes) = o.check()?;
        let code = n.code.unwrap_or(0);
        if !seen.insert((n.vendor, code)) {
            return Err(bad(
                &code.to_string(),
                if n.vendor {
                    "vendor sub-option set twice"
                } else {
                    "set twice"
                },
            ));
        }
        if n.vendor {
            vendor_len += 2 + bytes.len();
        } else if code == 43 {
            has43 = true;
        }
        out.push(n);
    }
    if vendor_len > MAX_BYTES {
        return Err(invalid("vendor sub-options exceed 255 bytes (option 43)"));
    }
    if has43 && vendor_len > 0 {
        return Err(invalid(
            "option 43 is set directly and through vendor sub-options: use one",
        ));
    }
    Ok(out)
}

/// `(code, bytes)` of every option, vendor sub-options folded into 43, by code.
/// Entries that fail to encode are skipped (they cannot be stored).
pub fn encode(opts: &[DhcpOption]) -> Vec<(u8, Vec<u8>)> {
    let mut plain: Vec<(u8, Vec<u8>)> = Vec::new();
    let mut vendor: Vec<(u8, Vec<u8>)> = Vec::new();
    for o in opts {
        let Ok((n, bytes)) = o.check() else { continue };
        let code = n.code.unwrap_or(0) as u8;
        if n.vendor {
            vendor.push((code, bytes));
        } else {
            plain.push((code, bytes));
        }
    }
    if !vendor.is_empty() {
        vendor.sort_by_key(|v| v.0);
        let mut b = Vec::new();
        for (c, v) in vendor {
            b.push(c);
            b.push(v.len() as u8);
            b.extend(v);
        }
        plain.push((43, b));
    }
    plain.sort_by_key(|p| p.0);
    plain
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Kea `option-data` entries.
pub fn kea_entries(opts: &[DhcpOption]) -> Vec<Value> {
    encode(opts)
        .into_iter()
        .map(|(c, b)| json!({"code": c, "csv-format": false, "data": hex(&b), "always-send": true}))
        .collect()
}

/// Option codes dnsmasq types as text (`dnsmasq --help dhcp`): root-path, extension-path,
/// nis-domain, netbios-scope, nis+-domain, tftp-server, bootfile-name, posix/tzdb timezone.
const DNSMASQ_TEXT: &[u8] = &[17, 18, 40, 47, 64, 66, 67, 100, 101];

/// dnsmasq `dhcp-option-force` lines for the pool tag. dnsmasq refuses raw
/// colon-hex for the options it knows by type (44 WINS, 119 domain search:
/// "bad IP address" / "bad domain", seen on the installed image), so address
/// lists and 119 go out in dnsmasq's own text form; everything else is a
/// decimal byte or colon hex.
pub fn dnsmasq_lines(tag: &str, opts: &[DhcpOption]) -> Vec<String> {
    let mut native: std::collections::HashMap<u8, String> = std::collections::HashMap::new();
    for o in opts {
        let Ok((n, _)) = o.check() else { continue };
        if n.vendor {
            continue;
        }
        let code = n.code.unwrap_or(0) as u8;
        match n.kind.as_deref() {
            Some("ip" | "ip-list") => {
                native.insert(code, words(&n.value).join(","));
            }
            Some("domain-list") if code == 119 => {
                native.insert(code, words(&n.value).join(","));
            }
            // string options dnsmasq knows by name (66 tftp-server, 67 bootfile-name, ...)
            // take the TEXT: colon hex would be sent as the literal characters
            Some("string") if DNSMASQ_TEXT.contains(&code) && !n.value.contains(['"', '\\']) => {
                native.insert(code, format!("\"{}\"", n.value));
            }
            _ => {}
        }
    }
    encode(opts)
        .into_iter()
        .map(|(c, b)| {
            let v = if let Some(t) = native.get(&c) {
                t.clone()
            } else if b.len() == 1 {
                b[0].to_string()
            } else {
                b.iter()
                    .map(|x| format!("{x:02x}"))
                    .collect::<Vec<_>>()
                    .join(":")
            };
            format!("dhcp-option-force=tag:{tag},{c},{v}")
        })
        .collect()
}

/// One line per option for the UI textarea: `name value`, `code type value`
/// or `vendor code type value`.
pub fn to_text(opts: &[DhcpOption]) -> String {
    opts.iter()
        .map(|o| match (&o.name, o.vendor) {
            (Some(n), _) => format!("{n} {}", o.value),
            (None, v) => format!(
                "{}{} {} {}",
                if v { "vendor " } else { "" },
                o.code.unwrap_or(0),
                o.kind.as_deref().unwrap_or("string"),
                o.value
            ),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn o(name: Option<&str>, code: Option<u16>, kind: Option<&str>, v: &str) -> DhcpOption {
        DhcpOption {
            name: name.map(Into::into),
            code,
            kind: kind.map(Into::into),
            value: v.into(),
            vendor: false,
        }
    }

    #[test]
    fn shortcuts_encode() {
        let l = validate(&[
            o(Some("tftp-server"), None, None, "tftp.lan"),
            o(Some("boot-file"), None, None, "pxelinux.0"),
            o(Some("wins"), None, None, "10.0.0.5, 10.0.0.6"),
            o(
                Some("domain-search"),
                None,
                None,
                "lan.example corp.example",
            ),
            o(
                Some("classless-routes"),
                None,
                None,
                "10.9.0.0/16 via 192.168.1.2; 0.0.0.0/0 192.168.1.1",
            ),
        ])
        .unwrap();
        let e = encode(&l);
        let get = |c: u8| e.iter().find(|x| x.0 == c).unwrap().1.clone();
        assert_eq!(get(66), b"tftp.lan");
        assert_eq!(get(67), b"pxelinux.0");
        assert_eq!(get(44), vec![10, 0, 0, 5, 10, 0, 0, 6]);
        assert_eq!(&get(119)[..5], &[3, b'l', b'a', b'n', 7]);
        assert_eq!(get(121), vec![16, 10, 9, 192, 168, 1, 2, 0, 192, 168, 1, 1]);
    }

    #[test]
    fn typed_values() {
        let (_, b) = o(None, Some(252), Some("string"), "http://wpad.lan/wpad.dat")
            .check()
            .unwrap();
        assert_eq!(b, b"http://wpad.lan/wpad.dat");
        assert_eq!(
            o(None, Some(200), Some("uint16"), "5").check().unwrap().1,
            vec![0, 5]
        );
        assert_eq!(
            o(None, Some(200), Some("uint8"), "5").check().unwrap().1,
            vec![5]
        );
        assert!(o(None, Some(200), Some("uint8"), "256").check().is_err());
        assert_eq!(
            o(None, Some(201), Some("hex"), "0a:0B ff")
                .check()
                .unwrap()
                .1,
            vec![10, 11, 255]
        );
        assert!(o(None, Some(201), Some("hex"), "abc").check().is_err());
        assert!(o(None, Some(201), Some("ip"), "300.1.1.1").check().is_err());
    }

    #[test]
    fn rejects_reserved_range_dupes_and_injection() {
        for c in [0u16, 1, 3, 6, 15, 42, 51, 53, 61, 82, 255, 256, 1000] {
            assert!(o(None, Some(c), None, "x").check().is_err(), "code {c}");
        }
        assert!(o(None, None, None, "x").check().is_err());
        assert!(o(Some("nope"), None, None, "x").check().is_err());
        assert!(o(Some("wins"), Some(66), None, "10.0.0.1").check().is_err());
        assert!(o(None, Some(250), Some("string"), "a\nb").check().is_err());
        assert!(o(None, Some(250), Some("string"), "a\rb").check().is_err());
        assert!(o(None, Some(250), Some("string"), &"x".repeat(256))
            .check()
            .is_err());
        assert!(validate(&[o(None, Some(250), None, "a"), o(None, Some(250), None, "b")]).is_err());
        let many: Vec<_> = (0..33).map(|i| o(None, Some(100 + i), None, "a")).collect();
        assert!(validate(&many).is_err());
    }

    #[test]
    fn vendor_folds_into_43() {
        let mut a = o(None, Some(1), Some("string"), "ab");
        a.vendor = true;
        let mut b = o(None, Some(2), Some("uint8"), "7");
        b.vendor = true;
        let l = validate(&[a.clone(), b]).unwrap();
        assert_eq!(encode(&l), vec![(43, vec![1, 2, b'a', b'b', 2, 1, 7])]);
        assert!(validate(&[a, o(None, Some(43), Some("hex"), "00")]).is_err());
    }

    #[test]
    fn renders_both_backends() {
        let l = validate(&[
            o(Some("tftp-server"), None, None, "10.1.1.1"),
            o(None, Some(200), Some("uint8"), "10"),
        ])
        .unwrap();
        let d = dnsmasq_lines("p1", &l);
        assert_eq!(d[0], "dhcp-option-force=tag:p1,66,\"10.1.1.1\"");
        assert_eq!(d[1], "dhcp-option-force=tag:p1,200,10");
        let w = validate(&[
            o(Some("wins"), None, None, "10.0.0.5, 10.0.0.6"),
            o(Some("domain-search"), None, None, "a.example b.example"),
        ])
        .unwrap();
        assert_eq!(
            dnsmasq_lines("p1", &w),
            vec![
                "dhcp-option-force=tag:p1,44,10.0.0.5,10.0.0.6",
                "dhcp-option-force=tag:p1,119,a.example,b.example"
            ]
        );
        let k = kea_entries(&l);
        assert_eq!(k[0]["code"], 66);
        assert_eq!(k[0]["data"], "31302e312e312e31");
        assert_eq!(k[0]["csv-format"], false);
        assert_eq!(to_text(&l), "tftp-server 10.1.1.1\n200 uint8 10");
    }
}
