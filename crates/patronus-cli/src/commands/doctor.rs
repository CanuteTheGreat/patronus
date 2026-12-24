//! `patronus doctor`: the setup self-check, and the same verify-and-repair the boot pass runs at its end.
//!
//! - `patronus doctor`            PASS or FAIL per item with the exact fix (plain words, no quote characters: typed on a bare console).
//! - `patronus doctor --repair`   runs the boot pass again (seed + every applier), then checks again.
//! - `patronus doctor --bundle`   writes the support bundle (docs/SUPPORT-BUNDLE.md) and prints its path.
//!
//! The roles check never changes roles by itself: a router that swaps WAN and LAN on its own is worse than one that says so.

use super::apply::{self, ApplyOptions};
use colored::Colorize;
use patronus_config::applier::Phase;
use patronus_config::store::ConfigStore;
use patronus_network::setup_check::{self as sc, Report};
use std::path::{Path, PathBuf};

/// Print a report: PASS / FAIL, nothing else decorated beyond colour.
fn print_report(r: &Report) {
    for line in sc::render_text(r).lines() {
        if let Some(rest) = line.strip_prefix("  PASS") {
            println!("  {}{rest}", "PASS".green());
        } else if let Some(rest) = line.strip_prefix("  FAIL") {
            println!("  {}{rest}", "FAIL".red());
        } else {
            println!("{line}");
        }
    }
}

/// What the boot pass answers for: the way onto the network. DNS and the web UI start on their own schedule (a check right after the
/// services phase would cry wolf); `patronus doctor` shows them.
const BOOT_IDS: [&str; 6] = [
    "roles",
    "lan-dhcp-conflict",
    "lan-address",
    "dhcpcd",
    "dhcp-server",
    "dhcp-firewall",
];

/// Console and event for what could not be healed: never silent.
async fn announce(store: &ConfigStore, r: &Report) {
    for f in r.failed() {
        let line = if f.fix.is_empty() {
            format!("{}: {}", f.title, f.detail)
        } else {
            format!("{}: {} Fix: {}", f.title, f.detail, f.fix)
        };
        println!("{} {line}", "!".yellow());
        apply::console_notice(&line);
        let severity = if f.id == "roles" || f.id == "lan-address" {
            "critical"
        } else {
            "warning"
        };
        if let Err(e) = sc::record_event(store, &f.id, severity, &line).await {
            println!("{} could not record the event: {e}", "!".yellow());
        }
    }
}

/// End of a boot pass: check the LAN state, repair once, say so plainly when it still fails.
/// `reg` + `phases` are the pass that just ran. Skipped on the early pass that defers daemons.
pub async fn boot_verify(store: &ConfigStore, phases: Option<&[Phase]>) {
    if std::env::var_os("PATRONUS_DEFER_SERVICES").is_some()
        || phases.is_some_and(|p| !p.contains(&Phase::Services))
    {
        return;
    }
    let mut r = sc::inspect_boot(store).await;
    r.findings
        .retain(|f| BOOT_IDS.contains(&f.id.as_str()) || f.id == "firewall");
    if r.repairable() {
        println!(
            "{} setup check: {} -- repairing once",
            "!".yellow(),
            r.failed()
                .filter(|f| f.repairable)
                .map(|f| f.id.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
        // the same healing again: heal_lan + interfaces (dhcpcd release), firewall, daemons
        if let Err(e) = apply::seed(store, None).await {
            println!("{} seeding while repairing: {e}", "!".yellow());
        }
        let run = apply::registry()
            .apply_all(
                store,
                Some(&[
                    Phase::Interfaces,
                    Phase::Routes,
                    Phase::Firewall,
                    Phase::Services,
                ]),
            )
            .await;
        for o in run.failures() {
            println!(
                "{} repair: {} failed: {}",
                "!".yellow(),
                o.applier,
                o.error.as_deref().unwrap_or("")
            );
        }
        // daemons and addresses need a moment
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        r = sc::inspect_boot(store).await;
        r.findings
            .retain(|f| BOOT_IDS.contains(&f.id.as_str()) || f.id == "firewall");
    }
    sc::write_status(&r);
    announce(store, &r).await;
}

pub async fn run(
    db: Option<PathBuf>,
    repair: bool,
    bundle: bool,
    json: bool,
) -> anyhow::Result<()> {
    let store = apply::open_store(db.as_deref()).await?;
    let mut r = sc::inspect(&store).await;
    if repair && !r.ok() {
        println!("Repairing: running the boot pass again");
        store.close().await;
        if let Err(e) = apply::run(ApplyOptions {
            db: db.clone(),
            bootstrap: None,
            phases: None,
            dry_run: false,
        })
        .await
        {
            println!("{} the boot pass reported: {e}", "!".yellow());
        }
        let store2 = apply::open_store(db.as_deref()).await?;
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        r = sc::inspect(&store2).await;
        store2.close().await;
        println!();
    } else {
        store.close().await;
    }
    sc::write_status(&r);
    if json {
        println!("{}", serde_json::to_string_pretty(&r)?);
    } else {
        print_report(&r);
        let bad = r.failed().count();
        if bad == 0 {
            println!("\nAll checks passed.");
        } else {
            println!("\n{bad} check(s) failed.");
        }
    }
    if bundle {
        let p = make_bundle(&r, Path::new("/root"))?;
        println!("\nSupport bundle written. Its path is the last line:");
        println!("{}", p.display());
    }
    if !r.ok() {
        std::process::exit(1);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// support bundle (docs/SUPPORT-BUNDLE.md; same layout as the installer console's)
// ---------------------------------------------------------------------------

const SECRET_WORDS: [&str; 10] = [
    "password",
    "passwd",
    "secret",
    "psk",
    "token",
    "private_key",
    "privatekey",
    "passphrase",
    "api_key",
    "preshared",
];

/// Replace the value of every `key = value` / `key: value` line whose key names a secret.
pub fn redact(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for l in text.lines() {
        let sep = l.find(['=', ':']);
        let hit = sep.is_some_and(|i| {
            let k = l[..i].to_ascii_lowercase();
            SECRET_WORDS.iter().any(|w| k.contains(w))
                || k.trim().ends_with("hash")
                || k.contains("auth_key")
                || k.contains("authkey")
        });
        match (hit, sep) {
            (true, Some(i)) => {
                out.push_str(&l[..=i]);
                out.push_str(" <redacted>");
            }
            _ => out.push_str(l),
        }
        out.push('\n');
    }
    out
}

fn tail(s: &str, n: usize) -> String {
    let lines: Vec<&str> = s.lines().collect();
    lines[lines.len().saturating_sub(n)..].join("\n")
}

fn cmd_out(sh: &str) -> String {
    std::process::Command::new("sh")
        .args(["-c", sh])
        .output()
        .map(|o| {
            let mut s = String::from_utf8_lossy(&o.stdout).to_string();
            s.push_str(&String::from_utf8_lossy(&o.stderr));
            s
        })
        .unwrap_or_default()
}

/// `<dest>/patronus-support-<time>.tar.gz`, mode 0600, every text member redacted.
pub fn make_bundle(r: &Report, dest: &Path) -> anyhow::Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let now = chrono::Local::now().format("%Y%m%d-%H%M%S").to_string();
    let name = format!("patronus-support-{now}");
    // staging under the destination (root-only /root), removed again below
    std::fs::create_dir_all(dest)?;
    let stage = dest.join(format!(".{name}.stage"));
    std::fs::create_dir_all(&stage)?;
    std::fs::set_permissions(&stage, std::fs::Permissions::from_mode(0o700))?;
    let root = stage.join(&name);
    std::fs::create_dir_all(root.join("files"))?;
    std::fs::create_dir_all(root.join("cmd"))?;
    let put = |rel: &str, body: &str| -> std::io::Result<()> {
        let p = root.join(rel);
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d)?;
        }
        std::fs::write(&p, redact(body))?;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600))
    };
    put("cmd/doctor.txt", &sc::render_text(r))?;
    put("cmd/setup-status.json", &serde_json::to_string_pretty(r)?)?;
    for p in [
        "/etc/dhcpcd.conf",
        "/etc/hostname",
        "/etc/os-release",
        "/etc/patronus/patronus.toml",
        "/etc/dnsmasq.conf",
        "/etc/conf.d/patronus",
    ] {
        if let Ok(t) = std::fs::read_to_string(p) {
            put(&format!("files/{}", p.trim_start_matches('/')), &t)?;
        }
    }
    for p in [
        "/var/log/patronus/boot-apply.log",
        "/var/log/messages",
        "/var/log/patronus-dnsmasq.log",
    ] {
        if let Ok(t) = std::fs::read_to_string(p) {
            put(
                &format!("files/{}", p.trim_start_matches('/')),
                &tail(&t, 400),
            )?;
        }
    }
    let cmds: [(&str, &str); 12] = [
        ("ip-addr.txt", "ip -d addr"),
        ("ip-route.txt", "ip route; ip -6 route"),
        ("ip-link.txt", "ip -s link"),
        (
            "ethtool.txt",
            "for i in $(ls /sys/class/net); do echo == $i; ethtool $i 2>&1 | head -30; done",
        ),
        (
            "dhcpcd-processes.txt",
            "ps ax | grep -i dhcp | grep -v grep",
        ),
        ("listening.txt", "ss -lntu"),
        (
            "rc-status.txt",
            "rc-status -a 2>/dev/null || systemctl list-units --type=service --no-pager 2>/dev/null",
        ),
        (
            "dmesg-net.txt",
            "dmesg | grep -iE eth\\|enp\\|eno\\|link\\|dhcp\\|firmware | tail -150",
        ),
        (
            "version.txt",
            "patronus --version; cat /etc/patronus-release 2>&1; uname -a; date; patronus status 2>&1 | head -40",
        ),
        ("nft-ruleset.txt", "nft list ruleset 2>&1 | head -400"),
        ("dhcp-leases.txt", "cat /var/lib/misc/dnsmasq.leases 2>&1 | head -100"),
        (
            "journal.txt",
            "journalctl -b --no-pager -n 400 2>/dev/null | grep -iE patronus\\|dhcp\\|dnsmasq\\|network | tail -300",
        ),
    ];
    for (label, sh) in cmds {
        put(&format!("cmd/{label}"), &cmd_out(sh))?;
    }
    let out = dest.join(format!("{name}.tar.gz"));
    let st = std::process::Command::new("tar")
        .arg("-czf")
        .arg(&out)
        .arg("-C")
        .arg(&stage)
        .arg(&name)
        .status();
    let _ = std::fs::remove_dir_all(&stage);
    let st = st?;
    if !st.success() {
        anyhow::bail!("tar failed writing {}", out.display());
    }
    std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o600))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_are_redacted_and_the_rest_kept() {
        let t = "wan_interface = enp1s0\npassword = hunter2\nwpa_psk=abc\napi_token: xyz\nbind 10.0.0.1:53\nadmin_hash = $argon2$x\n";
        let r = redact(t);
        assert!(r.contains("wan_interface = enp1s0"));
        assert!(r.contains("bind 10.0.0.1:53"));
        for s in ["hunter2", "abc", "xyz", "argon2"] {
            assert!(!r.contains(s), "{r}");
        }
        assert!(r.contains("password = <redacted>"));
    }

    #[test]
    fn bundle_has_the_shared_layout() {
        let d = tempfile::tempdir().unwrap();
        let rep = Report::default();
        let p = make_bundle(&rep, d.path()).unwrap();
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        assert!(name.starts_with("patronus-support-") && name.ends_with(".tar.gz"));
        let l = std::process::Command::new("tar")
            .arg("-tzf")
            .arg(&p)
            .output()
            .unwrap();
        let l = String::from_utf8_lossy(&l.stdout);
        assert!(
            l.contains("/cmd/doctor.txt") && l.contains("/cmd/ip-addr.txt"),
            "{l}"
        );
    }
}
