//! Guard for the "never an HTTP 500 saying X is not installed" rule: every error the
//! appliers raise because a program of an optional component is missing must carry the
//! missing-program tag, so the web layer answers 424 with an install offer. A new
//! `Error::Service("... not installed ...")` without the tag fails here.

use std::path::Path;

fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            walk(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

fn sources() -> Vec<std::path::PathBuf> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    walk(&src, &mut files);
    files
}

#[test]
fn every_not_installed_error_is_tagged() {
    let mut bad = Vec::new();
    for f in sources() {
        let text = std::fs::read_to_string(&f).unwrap();
        // production code only: stop at the unit-test module
        let prod = text.split("#[cfg(test)]").next().unwrap_or(&text);
        let lines: Vec<&str> = prod.lines().collect();
        for (i, l) in lines.iter().enumerate() {
            if l.trim_start().starts_with("//") {
                continue;
            }
            if !(l.contains("Error::Service(") || l.contains("Error::Network(")) {
                continue;
            }
            // the statement: this line up to the first line that closes it (max 14 lines)
            let stmt: String = lines[i..(i + 14).min(lines.len())].join("\n");
            let stmt = stmt.split(");").next().unwrap_or(&stmt).to_string();
            // not about an optional component: iproute2 is always there, and a non-Portage host is its own 501
            if stmt.contains("emerge is not installed") || stmt.contains("\"ip is not installed\"")
            {
                continue;
            }
            let says_missing = stmt.contains("not installed")
                || (stmt.contains(" needs ") && stmt.contains("emerge "));
            if says_missing && !stmt.contains("tag_missing") && !stmt.contains("missing_program") {
                bad.push(format!("{}:{}", f.display(), i + 1));
            }
        }
    }
    assert!(
        bad.is_empty(),
        "untagged 'not installed' errors (add .tag_missing(\"<component>\")): {bad:#?}"
    );
}

#[test]
fn every_tagged_component_exists_in_the_catalog() {
    let mut ids = Vec::new();
    for f in sources() {
        let t = std::fs::read_to_string(&f).unwrap();
        for key in [".tag_missing(\"", "missing_program(\""] {
            for part in t.split(key).skip(1) {
                if let Some(id) = part.split('"').next() {
                    ids.push(id.to_string());
                }
            }
        }
    }
    assert!(ids.len() >= 20, "found only {} tags", ids.len());
    for id in ids {
        assert!(
            patronus_network::packages::find(&id).is_some(),
            "{id:?} is tagged as a missing component but is not in packages::CATALOG"
        );
    }
}

#[test]
fn binaries_map_back_to_their_component() {
    use patronus_network::packages::component_for_binary as c;
    assert_eq!(c("/usr/sbin/keepalived"), Some("keepalived"));
    assert_eq!(c("conntrackd"), Some("conntrackd"));
    assert_eq!(c("swanctl"), Some("strongswan"));
    assert_eq!(c("rsyslogd"), Some("rsyslog"));
    assert_eq!(c("openvpn"), Some("openvpn"));
    assert_eq!(c("nothing-here"), None);
}
