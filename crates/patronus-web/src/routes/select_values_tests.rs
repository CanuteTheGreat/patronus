//! Every drop-down the page builds with `N.select('field', [...options...])` offers only values the server accepts.
//!
//! Why: the DNS page offered the block mode "refused" and the dynamic-DNS page offered two services the server did not
//! know; saving failed with an error about a choice the page itself had made. The server's allowed values are the
//! constants its own checks read; the page's literal lists are read from the page sources. A drop-down that is not in
//! the table below fails the test, so a new one has to say what the server accepts for it.
//!
//! Limits: only option lists written out in the page source are read (a list built from the API answer is not), and the
//! table keys are the script file and the field name.

use std::path::PathBuf;

fn ui2_js() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("ui2/js")
}

/// (file, field) -> what the server accepts; `None` = not a fixed list of the server (said why).
fn accepted(file: &str, field: &str) -> Option<Option<Vec<String>>> {
    use patronus_network as n;
    let v = |l: &[&str]| Some(Some(l.iter().map(|s| s.to_string()).collect::<Vec<_>>()));
    match (file, field) {
        ("net-dns.js", "mode") => v(n::dns::MODES),
        ("net-dns.js", "block_mode") => v(n::dns::BLOCK_MODES),
        ("net-dns.js", "kind") => v(n::dnsfilter::ALLOW_KINDS),
        ("net-dns.js", "format") => v(n::dnsfilter::FORMATS),
        ("net-dns.js", "provider") => v(n::ddns::PROVIDERS),
        ("net-dns.js", "family") => v(n::ddns::FAMILIES),
        // empty = "as the global setting", true/false = the override: a three-way switch, not a list of names
        ("net-dns.js", "lgb") => Some(None),
        ("net-dhcp.js", "backend") => v(n::dhcp::BACKENDS),
        ("net-dhcp.js", "ra_backend") => v(n::dhcp::RA_BACKENDS),
        ("net-dhcp.js", "mode") => v(n::ra::MODES),
        ("net-wifi.js", "bands") => v(n::apwifi::NET_BANDS),
        ("net-wifi.js", "security") => v(n::apwifi::NET_SECURITIES),
        ("net-wifi.js", "width5") => Some(Some(
            n::apwifi::WIDTHS_5.iter().map(|w| w.to_string()).collect(),
        )),
        ("net-wifi.js", "width24") => Some(Some(
            n::apwifi::WIDTHS_24.iter().map(|w| w.to_string()).collect(),
        )),
        // the networks offered come from the running router (an empty first choice = none)
        ("net-wifi.js", "network") | ("net-gateways.js", "d4") | ("net-gateways.js", "d6") => {
            Some(None)
        }
        ("net-interfaces.js", "ipv4_mode") => v(n::netconf::V4_MODES),
        ("net-interfaces.js", "ipv6_mode") => v(n::netconf::V6_MODES),
        ("net-interfaces.js", "security") => v(n::wifi_client::SECURITIES),
        ("net-ntp.js", "acl_mode") => v(n::ntp::ACL_MODES),
        ("net-gateways.js", "family") => v(n::routes::FAMILIES),
        ("net-gateways.js", "trigger") => v(n::routes::TRIGGERS),
        _ => None,
    }
}

/// The text between the matching brackets that start at `open` (a `[`), and the index after it.
fn bracketed(t: &str, open: usize) -> Option<(&str, usize)> {
    let b = t.as_bytes();
    let (mut depth, mut i, mut quote) = (0i32, open, 0u8);
    while i < b.len() {
        let c = b[i];
        if quote != 0 {
            if c == b'\\' {
                i += 1;
            } else if c == quote {
                quote = 0;
            }
        } else if c == b'\'' || c == b'"' {
            quote = c;
        } else if c == b'[' {
            depth += 1;
        } else if c == b']' {
            depth -= 1;
            if depth == 0 {
                return Some((&t[open + 1..i], i + 1));
            }
        }
        i += 1;
    }
    None
}

/// The values of a literal option list: `'a'` or `['a', 'label']` entries.
fn values(list: &str) -> Vec<String> {
    let mut out = Vec::new();
    let (mut i, b) = (0usize, list.as_bytes());
    let mut depth = 0;
    while i < b.len() {
        match b[i] {
            b'[' => {
                depth += 1;
                i += 1;
                // the first string after a `[` is the value
                while i < b.len() && b[i] == b' ' {
                    i += 1;
                }
                if i < b.len() && (b[i] == b'\'' || b[i] == b'"') {
                    let q = b[i];
                    let start = i + 1;
                    i = start;
                    while i < b.len() && b[i] != q {
                        i += 1;
                    }
                    out.push(list[start..i].to_string());
                    i += 1;
                    // skip the label
                    let mut quote = 0u8;
                    while i < b.len() {
                        if quote != 0 {
                            if b[i] == b'\\' {
                                i += 1;
                            } else if b[i] == quote {
                                quote = 0;
                            }
                        } else if b[i] == b'\'' || b[i] == b'"' {
                            quote = b[i];
                        } else if b[i] == b']' {
                            break;
                        }
                        i += 1;
                    }
                }
            }
            b']' => {
                depth -= 1;
                i += 1;
            }
            q @ (b'\'' | b'"') if depth == 0 => {
                let start = i + 1;
                i = start;
                while i < b.len() && b[i] != q {
                    i += 1;
                }
                out.push(list[start..i].to_string());
                i += 1;
            }
            _ => i += 1,
        }
    }
    out
}

/// (file, field, values) of every `N.select('field', [literal list]` in the page scripts.
fn page_selects() -> Vec<(String, String, Vec<String>)> {
    let mut out = Vec::new();
    let mut files: Vec<_> = std::fs::read_dir(ui2_js())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "js"))
        .collect();
    files.sort();
    for f in files {
        let name = f.file_name().unwrap().to_string_lossy().to_string();
        let t = std::fs::read_to_string(&f).unwrap();
        let mut at = 0;
        while let Some(p) = t[at..].find("N.select(") {
            let start = at + p + "N.select(".len();
            at = start;
            let rest = t[start..].trim_start();
            let rest_off = t.len() - rest.len();
            let Some(q) = rest.chars().next().filter(|c| *c == '\'' || *c == '"') else {
                continue;
            };
            let Some(end) = rest[1..].find(q) else {
                continue;
            };
            let field = rest[1..1 + end].to_string();
            let after = rest[end + 2..].trim_start();
            let Some(after) = after.strip_prefix(',') else {
                continue;
            };
            let after = after.trim_start();
            if !after.starts_with('[') {
                continue; // a list built in script (from the API), not a literal one
            }
            let off = t.len() - after.len();
            let _ = rest_off;
            if let Some((list, _)) = bracketed(&t, off) {
                out.push((name.clone(), field, values(list)));
            }
        }
    }
    out
}

#[test]
fn the_reader_reads_both_list_shapes() {
    assert_eq!(values("'a', 'b'"), ["a", "b"]);
    assert_eq!(values("['a', 'Label, with comma'], ['b', 'B']"), ["a", "b"]);
    let t = "x [['a','A'],['b','B']] y";
    assert_eq!(bracketed(t, 2).unwrap().0, "['a','A'],['b','B']");
}

#[test]
fn the_pages_read_enough_selects_to_mean_something() {
    let s = page_selects();
    assert!(
        s.len() >= 20,
        "only {} selects read: did the page code change its way of building them?",
        s.len()
    );
    assert!(s
        .iter()
        .any(|(_, f, v)| f == "block_mode" && v.contains(&"nxdomain".to_string())));
}

#[test]
fn every_page_dropdown_offers_only_what_the_server_accepts() {
    let mut problems = Vec::new();
    for (file, field, vals) in page_selects() {
        match accepted(&file, &field) {
            None => problems.push(format!(
                "{file}: the drop-down '{field}' is not in select_values_tests.rs: say which constant of the server lists its values"
            )),
            Some(None) => {}
            Some(Some(ok)) => {
                for v in &vals {
                    if !ok.contains(v) {
                        problems.push(format!(
                            "{file}: '{field}' offers {v:?}, the server accepts {ok:?}"
                        ));
                    }
                }
            }
        }
    }
    assert!(problems.is_empty(), "\n{}", problems.join("\n"));
}
