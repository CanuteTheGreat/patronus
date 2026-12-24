//! Patronus's side of the config merge (`config_merge`): which files are
//! merged, where the defaults/bases/backups live, and the schema checks.
//!
//! Layout (relative to the root, `/` on a live system):
//! * live            `etc/patronus/<file>`
//! * shipped default `usr/share/patronus/defaults/<file>` (the package installs it next to the protected `/etc` copy)
//! * last base       `var/lib/patronus/config-base/<file>`
//! * backups/reports `var/lib/patronus/config-merge/`

use crate::config_merge::{self, MergeError, Mode, Outcome, Spec};
use chrono::{DateTime, Utc};
use std::path::Path;

/// patronus.toml as shipped before the merge existed (the base of the first merge on an old system)
const LEGACY_PATRONUS_TOML: &str = include_str!("../legacy/patronus.toml");
const LEGACY_WEB_AUTH_TOML: &str = include_str!("../legacy/web-auth.toml");

pub const FILES: [&str; 2] = ["patronus.toml", "web-auth.toml"];

pub fn specs(root: &Path, version: &str) -> Vec<Spec> {
    FILES
        .iter()
        .map(|f| Spec {
            product: "patronus".into(),
            live: root.join("etc/patronus").join(f),
            shipped: root.join("usr/share/patronus/defaults").join(f),
            base_dir: root.join("var/lib/patronus/config-base"),
            state_dir: root.join("var/lib/patronus/config-merge"),
            legacy_base: Some(
                match *f {
                    "patronus.toml" => LEGACY_PATRONUS_TOML,
                    _ => LEGACY_WEB_AUTH_TOML,
                }
                .to_string(),
            ),
            version: version.to_string(),
        })
        .collect()
}

fn ty(t: &toml::Table, path: &[&str], kind: &str) -> Result<(), String> {
    let mut v: Option<&toml::Value> = None;
    let mut cur = t;
    for (i, seg) in path.iter().enumerate() {
        match cur.get(*seg) {
            None => return Ok(()),
            Some(x) if i + 1 == path.len() => v = Some(x),
            Some(toml::Value::Table(n)) => cur = n,
            Some(_) => return Err(format!("[{}] must be a table", path[..=i].join("."))),
        }
    }
    let Some(v) = v else { return Ok(()) };
    let ok = match kind {
        "string" => v.is_str(),
        "bool" => v.is_bool(),
        "port" => v
            .as_integer()
            .map(|n| (0..=65535).contains(&n))
            .unwrap_or(false),
        "ports" => v
            .as_array()
            .map(|a| {
                a.iter().all(|x| {
                    x.as_integer()
                        .map(|n| (1..=65535).contains(&n))
                        .unwrap_or(false)
                })
            })
            .unwrap_or(false),
        "strings" => v
            .as_array()
            .map(|a| a.iter().all(|x| x.is_str()))
            .unwrap_or(false),
        _ => true,
    };
    if ok {
        Ok(())
    } else {
        Err(format!("{} must be a {kind}", path.join(".")))
    }
}

fn one_of(t: &toml::Table, path: &[&str], allowed: &[&str]) -> Result<(), String> {
    ty(t, path, "string")?;
    let mut cur = Some(t);
    let mut v = None;
    for (i, seg) in path.iter().enumerate() {
        match cur.and_then(|c| c.get(*seg)) {
            Some(toml::Value::Table(n)) => cur = Some(n),
            Some(x) if i + 1 == path.len() => v = x.as_str(),
            _ => return Ok(()),
        }
    }
    match v {
        Some(s) if !allowed.contains(&s) => Err(format!(
            "{} must be one of {}",
            path.join("."),
            allowed.join(", ")
        )),
        _ => Ok(()),
    }
}

/// Schema check of a merged file: the same readers the product uses (first-boot
/// roles) plus the types and choices of the documented keys. Unknown keys pass.
pub fn validate(file: &str, text: &str) -> Result<(), String> {
    let t: toml::Table = text.parse().map_err(|e| format!("{e}"))?;
    match file {
        "patronus.toml" => {
            crate::defaults::Bootstrap::parse(text)
                .and_then(|b| b.validate())
                .map_err(|e| e.to_string())?;
            for k in ["hostname", "domain", "timezone"] {
                ty(&t, &["system", k], "string")?;
            }
            for k in ["default_input", "default_forward", "default_output"] {
                one_of(&t, &["firewall", k], &["accept", "drop", "reject"])?;
            }
            ty(&t, &["firewall", "ipv6"], "bool")?;
            ty(&t, &["web", "listen_addr"], "string")?;
            ty(&t, &["web", "https_port"], "port")?;
            ty(&t, &["web", "http_redirect_port"], "port")?;
            ty(&t, &["web", "extra_https_ports"], "ports")?;
            ty(&t, &["web", "tls_cert"], "string")?;
            ty(&t, &["web", "tls_key"], "string")?;
            one_of(
                &t,
                &["update", "channel"],
                &["stable", "testing", "daily", "development"],
            )?;
            for k in ["overlay_uri", "binhost_uri", "repo_location"] {
                ty(&t, &["update", k], "string")?;
            }
            one_of(
                &t,
                &["logging", "level"],
                &["trace", "debug", "info", "warn", "error"],
            )?;
            Ok(())
        }
        "web-auth.toml" => {
            for k in ["admin_groups", "operator_groups", "readonly_groups"] {
                ty(&t, &[k], "strings")?;
            }
            for k in ["allow_root", "legacy_local_login"] {
                ty(&t, &[k], "bool")?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

pub fn run_all(
    root: &Path,
    version: &str,
    mode: Mode,
    now: DateTime<Utc>,
) -> Vec<(String, Result<Outcome, MergeError>)> {
    specs(root, version)
        .into_iter()
        .map(|s| {
            let name = s.live.file_name().unwrap().to_string_lossy().into_owned();
            let n = name.clone();
            let r = config_merge::run(&s, mode, &move |t| validate(&n, t), now);
            (name, r)
        })
        .collect()
}

/// Restore every file whose last merge changed it (or just `only`).
pub fn revert(
    root: &Path,
    version: &str,
    only: Option<&str>,
    now: DateTime<Utc>,
) -> Vec<(String, Result<Outcome, MergeError>)> {
    specs(root, version)
        .into_iter()
        .filter(|s| {
            let name = s.live.file_name().unwrap().to_string_lossy();
            only.map(|o| o == name).unwrap_or(true)
                && config_merge::last_outcome(s)
                    .map(|o| o.backup.is_some() && !o.reverted)
                    .unwrap_or(false)
        })
        .map(|s| {
            let name = s.live.file_name().unwrap().to_string_lossy().into_owned();
            let n = name.clone();
            let r = config_merge::revert(&s, &move |t| validate(&n, t), now);
            (name, r)
        })
        .collect()
}

/// `pkg_preinst`: remember the defaults about to be replaced as the merge bases.
pub fn snapshot_bases(root: &Path, version: &str) -> Vec<(String, Result<bool, MergeError>)> {
    specs(root, version)
        .into_iter()
        .map(|s| {
            (
                s.live.file_name().unwrap().to_string_lossy().into_owned(),
                config_merge::snapshot_base(&s),
            )
        })
        .collect()
}

/// The last merge/revert of each file, for the System page.
pub fn status(root: &Path, version: &str) -> serde_json::Value {
    let mut files = Vec::new();
    let (mut added, mut kept, mut conflicts) = (0, 0, 0);
    for s in specs(root, version) {
        let pending = !s.cfg_files().is_empty();
        if let Some(o) = config_merge::last_outcome(&s) {
            if o.report.changes_file() || !o.report.conflicts.is_empty() || o.reverted {
                added += o.report.added.len();
                kept += o.report.kept.len();
                conflicts += o.report.conflicts.len();
            }
            files.push(serde_json::json!({"file": o.file, "outcome": o, "cfg_pending": pending}));
        } else {
            files.push(serde_json::json!({"file": s.live.display().to_string(), "outcome": null, "cfg_pending": pending}));
        }
    }
    serde_json::json!({
        "files": files,
        "added": added, "kept": kept, "conflicts": conflicts,
        "summary": format!("configuration updated: {added} keys added, {kept} kept, {conflicts} conflicts"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shipped_defaults_validate_and_the_legacy_bases_are_what_old_systems_have() {
        for (f, t) in [
            ("patronus.toml", LEGACY_PATRONUS_TOML),
            ("web-auth.toml", LEGACY_WEB_AUTH_TOML),
        ] {
            validate(f, t).unwrap();
        }
        assert!(
            LEGACY_PATRONUS_TOML.contains("[dhcp]"),
            "the base has the dead key the merge retires"
        );
    }

    #[test]
    fn schema_rejects_wrong_types_and_choices() {
        assert!(validate("patronus.toml", "[web]\nhttps_port = \"x\"\n").is_err());
        assert!(validate("patronus.toml", "[web]\nhttps_port = 70000\n").is_err());
        assert!(validate("patronus.toml", "[update]\nchannel = \"nightly\"\n").is_err());
        assert!(validate("patronus.toml", "[firewall]\ndefault_input = \"maybe\"\n").is_err());
        assert!(validate(
            "patronus.toml",
            "[web]\nhttps_port = 8443\n[unknown]\nx = 1\n"
        )
        .is_ok());
        assert!(validate("web-auth.toml", "admin_groups = [1]\n").is_err());
    }

    /// the whole point: the PREVIOUS shipped patronus.toml, edited by an admin, updated to the NEW template
    #[test]
    fn old_system_update_comments_out_dhcp_enabled_and_keeps_every_admin_setting() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let new_default = include_str!("../../../gentoo/net-firewall/patronus/files/patronus.toml");
        assert!(
            !new_default.lines().any(|l| l.trim() == "[dhcp]"),
            "the template no longer has [dhcp] enabled=false"
        );
        let nt: toml::Table = new_default.parse().unwrap();
        assert!(nt.get("dhcp").is_none());
        let live = LEGACY_PATRONUS_TOML
            .replace("hostname = \"patronus\"", "hostname = \"edge-fw\"")
            .replace("wan_interface = \"eth0\"", "wan_interface = \"enp3s0\"")
            .replace("# https_port = 443", "https_port = 8443")
            .replace("# channel = \"stable\"", "channel = \"testing\"")
            .replace("listen_addr = \"0.0.0.0\"", "listen_addr = \"10.1.1.1\"");
        let s = &specs(root, "9")[0];
        std::fs::create_dir_all(s.live.parent().unwrap()).unwrap();
        std::fs::create_dir_all(s.shipped.parent().unwrap()).unwrap();
        std::fs::write(&s.live, &live).unwrap();
        std::fs::write(&s.shipped, new_default).unwrap();
        std::fs::write(
            s.live.with_file_name("._cfg0000_patronus.toml"),
            new_default,
        )
        .unwrap();
        let out = run_all(root, "9", Mode::Apply, Utc::now());
        let o = out
            .into_iter()
            .find(|(n, _)| n == "patronus.toml")
            .unwrap()
            .1
            .unwrap();
        assert_eq!(o.status, config_merge::Status::Merged, "{o:?}");
        // every key the new shipped file no longer has is commented out with a note, the admin's value kept in the comment
        let mut removed: Vec<String> = o.report.removed.iter().map(|r| r.key.clone()).collect();
        removed.sort();
        assert_eq!(
            removed,
            [
                "dhcp.enabled",
                "dns.enabled",
                "dns.forwarders",
                "firewall.default_forward",
                "firewall.default_input",
                "firewall.default_output",
                "firewall.ipv6",
                "logging.level",
                "monitoring.enabled",
                "system.domain",
                "system.hostname",
                "system.timezone",
                "vpn.openvpn.enabled",
                "vpn.wireguard.enabled",
                "web.listen_addr"
            ]
        );
        let text = std::fs::read_to_string(&s.live).unwrap();
        assert!(
            text.contains("# enabled = false") && text.contains("# [dhcp]"),
            "{text}"
        );
        let t: toml::Table = text.parse().unwrap();
        // the dead [system] section is commented out, the admin's value stays readable in the comment
        assert!(t.get("system").is_none());
        assert!(text.contains("# hostname = \"edge-fw\""), "{text}");
        // a value the admin set under a section the product still reads stays live
        assert_eq!(t["update"]["channel"].as_str(), Some("testing"));
        assert_eq!(t["network"]["wan_interface"].as_str(), Some("enp3s0"));
        assert_eq!(t["web"]["https_port"].as_integer(), Some(8443));
        assert!(t.get("dhcp").is_none());
        assert!(!s.live.with_file_name("._cfg0000_patronus.toml").exists());
        assert!(status(root, "9")["summary"]
            .as_str()
            .unwrap()
            .starts_with("configuration updated: "));
        // and the revert restores the old bytes
        let r = revert(root, "9", None, Utc::now());
        assert_eq!(r.len(), 1);
        assert_eq!(std::fs::read_to_string(&s.live).unwrap(), live);
    }
}
