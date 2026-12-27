//! Optional components through Portage (USE=plugins): the daemons behind
//! Patronus' USE flags (miniupnpd for `upnp`, squid for `web-proxy`, ...)
//! can be installed, updated and removed from the Packages page instead of
//! by hand. Every action is one `emerge` run as a background job whose output
//! is kept; binary packages from the Gentoo binhost are preferred
//! (`--getbinpkg --usepkg`), and what the build then lacks is compiled. Only
//! the catalog below can be touched: a request names a component id, never an
//! atom or an argument. On a system without Portage the page says so and every
//! action answers 501.

use crate::supervise::{which, NetPaths};
use patronus_config::store::ConfigStore;
use patronus_core::{Error, Result};
use serde_json::{json, Value};
use sqlx::Row;
use std::path::PathBuf;

pub struct Component {
    pub id: &'static str,
    /// the Patronus USE flag / cargo feature this daemon serves
    pub feature: &'static str,
    pub title: &'static str,
    pub atom: &'static str,
    /// a program that exists once the package is installed
    pub binary: &'static str,
}

pub const CATALOG: &[Component] = &[
    Component {
        id: "cronie",
        feature: "cron",
        title: "Cron daemon (cronie)",
        atom: "sys-process/cronie",
        binary: "crond",
    },
    Component {
        id: "ethtool",
        feature: "offload",
        title: "NIC offload settings (ethtool)",
        atom: "sys-apps/ethtool",
        binary: "ethtool",
    },
    Component {
        id: "igmpproxy",
        feature: "igmp",
        title: "IGMP proxy",
        atom: "net-misc/igmpproxy",
        binary: "igmpproxy",
    },
    Component {
        id: "avahi",
        feature: "mdns",
        title: "mDNS repeater (Avahi)",
        atom: "net-dns/avahi",
        binary: "avahi-daemon",
    },
    Component {
        id: "miniupnpd",
        feature: "upnp",
        title: "UPnP / NAT-PMP daemon",
        atom: "net-misc/miniupnpd[nftables]",
        binary: "miniupnpd",
    },
    Component {
        id: "squid",
        feature: "web-proxy",
        title: "Squid web proxy",
        atom: "net-proxy/squid",
        binary: "squid",
    },
    Component {
        id: "haproxy",
        feature: "reverse-proxy",
        title: "HAProxy reverse proxy / load balancer",
        atom: "net-proxy/haproxy",
        binary: "haproxy",
    },
    Component {
        id: "frr",
        feature: "dynamic-routing",
        title: "FRRouting (BGP/OSPF)",
        atom: "net-misc/frr",
        binary: "vtysh",
    },
    Component {
        id: "softflowd",
        feature: "netflow",
        title: "NetFlow exporter",
        atom: "net-analyzer/softflowd",
        binary: "softflowd",
    },
    Component {
        id: "tayga",
        feature: "nat64",
        title: "NAT64 (tayga)",
        atom: "net-proxy/tayga",
        binary: "tayga",
    },
    Component {
        id: "xl2tpd",
        feature: "l2tp",
        title: "L2TP daemon",
        atom: "net-dialup/xl2tpd",
        binary: "xl2tpd",
    },
    Component {
        id: "rsyslog",
        feature: "syslog",
        title: "Remote syslog",
        atom: "app-admin/rsyslog",
        binary: "rsyslogd",
    },
    Component {
        id: "keepalived",
        feature: "ha",
        title: "VRRP (keepalived)",
        atom: "sys-cluster/keepalived",
        binary: "keepalived",
    },
    Component {
        id: "suricata",
        feature: "intrusion-detection",
        title: "Suricata IDS/IPS",
        atom: "net-analyzer/suricata",
        binary: "suricata",
    },
    Component {
        id: "openvpn",
        feature: "vpn-openvpn",
        title: "OpenVPN",
        atom: "net-vpn/openvpn",
        binary: "openvpn",
    },
    Component {
        id: "strongswan",
        feature: "vpn-ipsec",
        title: "strongSwan (IPsec)",
        atom: "net-vpn/strongswan",
        binary: "swanctl",
    },
    Component {
        id: "wpa-supplicant",
        feature: "wifi-client",
        title: "wpa_supplicant (Wi-Fi uplink)",
        atom: "net-wireless/wpa_supplicant",
        binary: "wpa_supplicant",
    },
    Component {
        id: "hostapd",
        feature: "wifi-ap",
        title: "hostapd (Wi-Fi access point)",
        atom: "net-wireless/hostapd",
        binary: "hostapd",
    },
    Component {
        id: "wireguard-tools",
        feature: "vpn-wireguard",
        title: "WireGuard tools",
        atom: "net-vpn/wireguard-tools",
        binary: "wg",
    },
    Component {
        id: "dhcpcd",
        feature: "dhcpcd",
        title: "dhcpcd (DHCP client)",
        atom: "net-misc/dhcpcd",
        binary: "dhcpcd",
    },
    Component {
        id: "conntrackd",
        feature: "ha",
        title: "Connection-state sync (conntrackd)",
        atom: "net-firewall/conntrack-tools",
        binary: "conntrackd",
    },
    Component {
        id: "dnsmasq",
        feature: "dhcp-server",
        title: "dnsmasq (DHCP and DNS forwarder)",
        atom: "net-dns/dnsmasq",
        binary: "dnsmasq",
    },
    Component {
        id: "unbound",
        feature: "dns-server",
        title: "Unbound (DNS resolver)",
        atom: "net-dns/unbound",
        binary: "unbound",
    },
    Component {
        id: "chrony",
        feature: "ntp-server",
        title: "chrony (time server)",
        atom: "net-misc/chrony",
        binary: "chronyd",
    },
    Component {
        id: "gpsd",
        feature: "ntp-server",
        title: "gpsd (GPS time reference)",
        atom: "sci-geosciences/gpsd",
        binary: "gpsd",
    },
    Component {
        id: "radvd",
        feature: "dhcp-server",
        title: "radvd (IPv6 router advertisements)",
        atom: "net-misc/radvd",
        binary: "radvd",
    },
    Component {
        id: "kea",
        feature: "dhcp-server",
        title: "Kea DHCP server",
        atom: "net-misc/kea",
        binary: "kea-dhcp4",
    },
    Component {
        id: "ppp",
        feature: "pppoe",
        title: "PPP daemon (PPPoE, L2TP)",
        atom: "net-dialup/ppp",
        binary: "pppd",
    },
    Component {
        id: "openssh",
        feature: "ssh",
        title: "OpenSSH server",
        atom: "net-misc/openssh",
        binary: "sshd",
    },
    Component {
        id: "tcpdump",
        feature: "diagnostics",
        title: "tcpdump (packet capture)",
        atom: "net-analyzer/tcpdump",
        binary: "tcpdump",
    },
];

pub fn find(id: &str) -> Option<&'static Component> {
    CATALOG.iter().find(|c| c.id == id)
}

/// The catalog component whose package provides the program `bin` (a name or a path).
pub fn component_for_binary(bin: &str) -> Option<&'static str> {
    let name = bin.rsplit('/').next().unwrap_or(bin);
    let alias = match name {
        "mtr" | "traceroute" => return None,
        "vtysh" | "zebra" | "bgpd" | "ospfd" => "vtysh",
        "xl2tpd-control" => "xl2tpd",
        "ipsec" | "charon" | "swanctl" => "swanctl",
        "unbound-control" | "unbound-checkconf" => "unbound",
        "hostapd_cli" => "hostapd",
        "wpa_cli" => "wpa_supplicant",
        "kea-dhcp6" | "kea-dhcp4" | "kea-dhcp-ddns" => "kea-dhcp4",
        "conntrack" => "conntrackd",
        n => n,
    };
    CATALOG.iter().find(|c| c.binary == alias).map(|c| c.id)
}

/// The command line for an action on a component (nothing user-supplied).
pub fn emerge_args(c: &Component, action: &str) -> Option<Vec<String>> {
    let atom = c.atom.to_string();
    Some(match action {
        "install" => ["--noreplace", "--getbinpkg", "--usepkg", "--quiet-build"]
            .iter()
            .map(|s| s.to_string())
            .chain([atom])
            .collect(),
        "update" => ["--update", "--getbinpkg", "--usepkg", "--quiet-build"]
            .iter()
            .map(|s| s.to_string())
            .chain([atom])
            .collect(),
        "remove" => vec!["--depclean".into(), "--quiet-build".into(), atom],
        _ => return None,
    })
}

pub fn emerge_path() -> Option<PathBuf> {
    which("emerge")
}

/// Where job logs and exit files live. NOT inside the net state dir: that
/// directory is mode 0700 root, so the web process (an unprivileged user)
/// could never read `job-N.exit` and every job stayed "running" forever.
/// The sibling `pkgjobs` dir is 0755 root-owned: readable, not writable.
pub fn jobs_dir_of(state_dir: &std::path::Path) -> PathBuf {
    state_dir.with_file_name("pkgjobs")
}

fn jobs_dir(paths: &NetPaths) -> PathBuf {
    jobs_dir_of(&paths.state_dir)
}

/// Problems that make every emerge fail at once (empty = Portage is usable).
/// `root` is "/" on a real system.
pub fn portage_problems_at(root: &std::path::Path) -> Vec<String> {
    let mut out = vec![];
    let rel = |p: &str| root.join(p.trim_start_matches('/'));
    let prof = rel("/etc/portage/make.profile");
    match std::fs::symlink_metadata(&prof) {
        Err(_) => out.push(
            "/etc/portage/make.profile does not exist (no Portage profile is selected)".to_string(),
        ),
        Ok(_) if std::fs::metadata(&prof).is_err() => {
            let t = std::fs::read_link(&prof)
                .map(|t| t.display().to_string())
                .unwrap_or_default();
            out.push(format!("/etc/portage/make.profile points at {t}, which does not exist (the Portage tree has not been synced)"));
        }
        Ok(_) => {}
    }
    let rc = rel("/etc/portage/repos.conf");
    let mut files = vec![];
    if rc.is_dir() {
        if let Ok(rd) = std::fs::read_dir(&rc) {
            files.extend(rd.flatten().map(|e| e.path()).filter(|p| p.is_file()));
        }
    } else if rc.is_file() {
        files.push(rc);
    }
    files.sort();
    for f in files {
        let t = std::fs::read_to_string(&f).unwrap_or_default();
        let mut section = String::new();
        for l in t.lines() {
            let l = l.trim();
            if let Some(n) = l.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
                section = n.to_string();
            } else if let Some(v) = l.strip_prefix("location") {
                let v = v.trim_start().trim_start_matches('=').trim();
                if !v.is_empty() && !rel(v).exists() {
                    out.push(format!("repository '{section}' expects its files in {v}, which does not exist (not synced yet)"));
                }
            }
        }
    }
    out
}

pub fn portage_problems() -> Vec<String> {
    // PATRONUS_PORTAGE_ROOT lets a test box point the check at a scratch tree
    let root = std::env::var_os("PATRONUS_PORTAGE_ROOT").unwrap_or_else(|| "/".into());
    portage_problems_at(std::path::Path::new(&root))
}

/// Drop terminal colour escapes from emerge output.
pub fn strip_ansi(t: &str) -> String {
    let mut o = String::with_capacity(t.len());
    let mut it = t.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\x1b' {
            if it.peek() == Some(&'[') {
                it.next();
                for d in it.by_ref() {
                    if d.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
        } else {
            o.push(c);
        }
    }
    o
}

/// Plain-words reason for a failed job, from the end of its log.
pub fn explain(log: &str) -> String {
    let l = log.to_lowercase();
    let has = |k: &[&str]| k.iter().any(|x| l.contains(x));
    if has(&[
        "make.profile is not a symlink",
        "profile is invalid",
        "nonexistent directory",
    ]) {
        "The Portage tree is missing or not synced, so no package can be resolved. Use \"Repair Portage configuration\" first.".into()
    } else if has(&[
        "could not resolve host",
        "temporary failure in name resolution",
        "network is unreachable",
        "connection timed out",
        "unable to fetch",
        "failed to connect",
    ]) {
        "The router could not reach the package servers. Check the WAN connection and DNS, then retry.".into()
    } else if has(&[
        "there are no ebuilds to satisfy",
        "no ebuilds to satisfy",
        "no match for",
    ]) {
        "This package is not in the synced Portage tree or binhost.".into()
    } else if has(&["no space left"]) {
        "The disk is full.".into()
    } else if has(&["permission denied"]) {
        "A permission error stopped the job.".into()
    } else {
        log.lines()
            .rev()
            .map(str::trim)
            .find(|x| !x.is_empty())
            .map(|x| format!("The last line of output was: {x}"))
            .unwrap_or_else(|| "The job produced no output.".into())
    }
}

fn tail_lines(log: &str, n: usize) -> String {
    let v: Vec<&str> = log.lines().collect();
    v[v.len().saturating_sub(n)..].join("\n")
}

/// What the page shows: every component, whether its program is installed,
/// and the latest job per component.
pub async fn overview(store: &ConfigStore) -> Result<Value> {
    settle_jobs(store, &NetPaths::default()).await;
    let rows = sqlx::query(
        "SELECT id, component, action, status, started_at, finished_at, exit_code FROM package_jobs ORDER BY id DESC LIMIT 30",
    )
    .fetch_all(store.pool()?)
    .await
    .map_err(|e| Error::Config(format!("read package_jobs: {e}")))?;
    let jobs: Vec<Value> = rows
        .iter()
        .map(|r| {
            let (id, status): (i64, String) = (r.get(0), r.get(3));
            let mut j = json!({"id": id, "component": r.get::<String,_>(1), "action": r.get::<String,_>(2),
                   "status": status, "started_at": r.get::<i64,_>(4),
                   "finished_at": r.get::<Option<i64>,_>(5), "exit_code": r.get::<Option<i64>,_>(6)});
            if status == "failed" {
                let log = std::fs::read(jobs_dir(&NetPaths::default()).join(format!("job-{id}.log")))
                    .map(|b| String::from_utf8_lossy(&b).into_owned())
                    .unwrap_or_default();
                let log = strip_ansi(&log);
                j["reason"] = json!(explain(&log));
                j["log_tail"] = json!(tail_lines(&log, 8));
            }
            j
        })
        .collect();
    let comps: Vec<Value> = CATALOG
        .iter()
        .map(|c| {
            json!({"id": c.id, "feature": c.feature, "title": c.title, "atom": c.atom,
                   "installed": which(c.binary).is_some(),
                   "last_job": jobs.iter().find(|j| j["component"] == c.id)})
        })
        .collect();
    let problems = if emerge_path().is_some() {
        portage_problems()
    } else {
        vec![]
    };
    Ok(
        json!({"portage": emerge_path().is_some(), "portage_problems": problems,
              "components": comps, "jobs": jobs}),
    )
}

/// Serializes `start` (the check for a running job and the insert).
static START: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn exit_file(paths: &NetPaths, id: i64) -> PathBuf {
    jobs_dir(paths).join(format!("job-{id}.exit"))
}

/// A job's shell wrote its pid first; with no exit file and no such process
/// the job was killed (reboot, OOM): it can never finish by itself.
fn job_alive(paths: &NetPaths, id: i64) -> bool {
    match std::fs::read_to_string(jobs_dir(paths).join(format!("job-{id}.pid")))
        .ok()
        .and_then(|t| t.trim().parse::<u32>().ok())
    {
        Some(pid) => std::path::Path::new(&format!("/proc/{pid}")).exists(),
        None => false,
    }
}

/// Finish rows whose exit file exists; give up on rows with none after 6 h.
/// Returns the id of a job that is still running.
async fn settle_jobs(store: &ConfigStore, paths: &NetPaths) -> Option<i64> {
    let pool = store.pool().ok()?;
    let rows = sqlx::query("SELECT id, started_at FROM package_jobs WHERE status = 'running'")
        .fetch_all(pool)
        .await
        .ok()?;
    let now = chrono::Utc::now().timestamp();
    let mut live = None;
    for r in rows {
        let (id, started): (i64, i64) = (r.get(0), r.get(1));
        let code = std::fs::read_to_string(exit_file(paths, id))
            .ok()
            .and_then(|t| t.trim().parse::<i64>().ok());
        let (status, code) = match code {
            Some(c) => (if c == 0 { "ok" } else { "failed" }, Some(c)),
            None if now - started > 6 * 3600 => ("failed", Some(-1)),
            None if now - started > 5 && !job_alive(paths, id) => ("failed", Some(-1)),
            None => {
                live = Some(id);
                continue;
            }
        };
        let _ = sqlx::query(
            "UPDATE package_jobs SET status = ?, finished_at = ?, exit_code = ? WHERE id = ?",
        )
        .bind(status)
        .bind(now)
        .bind(code)
        .bind(id)
        .execute(pool)
        .await;
    }
    live
}

/// Start `action` on component `id` in the background (as root: directly when
/// we are root, else through the applyd broker); returns the job id.
pub async fn start(
    store: &std::sync::Arc<ConfigStore>,
    paths: &NetPaths,
    id: &str,
    action: &str,
) -> Result<i64> {
    let repair = id == "portage" && action == "repair";
    let cid: &str = if repair {
        "portage"
    } else {
        let c = find(id).ok_or_else(|| Error::Config(format!("no component {id:?}")))?;
        emerge_args(c, action).ok_or_else(|| {
            crate::lan::invalid(format!("action {action:?}: install, update or remove"))
        })?;
        c.id
    };
    let root = nix::unistd::geteuid().is_root();
    if emerge_path().is_none() {
        return Err(Error::Service(
            "not a Portage system: emerge is not installed (501)".into(),
        ));
    }
    if !repair {
        let p = portage_problems();
        if !p.is_empty() {
            return Err(crate::lan::invalid(format!(
                "Portage is not ready: {}. Use \"Repair Portage configuration\" on the Packages page first",
                p.join("; ")
            )));
        }
    }
    let _g = START.lock().await;
    if settle_jobs(store, paths).await.is_some() {
        return Err(crate::lan::invalid(
            "another package job is running (Portage allows one at a time)",
        ));
    }
    let jid = sqlx::query(
        "INSERT INTO package_jobs (component, action, status, started_at, log_path) VALUES (?, ?, 'running', ?, '')",
    )
    .bind(cid)
    .bind(action)
    .bind(chrono::Utc::now().timestamp())
    .execute(store.pool()?)
    .await
    .map_err(|e| Error::Config(format!("save job: {e}")))?
    .last_insert_rowid();
    let log = jobs_dir(paths).join(format!("job-{jid}.log"));
    let _ = sqlx::query("UPDATE package_jobs SET log_path = ? WHERE id = ?")
        .bind(log.to_string_lossy().as_ref())
        .bind(jid)
        .execute(store.pool()?)
        .await;
    let res = if root {
        spawn_emerge(&paths.state_dir, jid, cid, action)
    } else {
        crate::applyd::request_system(
            &crate::applyd::socket_path(),
            "package_job",
            json!({"job": jid, "component": cid, "action": action}),
        )
        .await
        .map(|_| ())
    };
    if let Err(e) = res {
        let _ = sqlx::query("UPDATE package_jobs SET status = 'failed', finished_at = ?, exit_code = -1 WHERE id = ?")
            .bind(chrono::Utc::now().timestamp())
            .bind(jid)
            .execute(store.pool()?)
            .await;
        return Err(e);
    }
    Ok(jid)
}

/// Portage settings the catalog's atoms need (keywords for components ::gentoo only keywords ~arch or not at all on an
/// architecture). The canonical copy is `crates/patronus-network/portage/`; the image ships the same file under `gentoo/live-iso/project/portage/` (a test keeps them equal: that tree is not in every build context). An
/// installed system from before they existed gets them here, written just before the install job runs, so the one click
/// works there too and not only on a new image. Only a file that is ours (starts with the marker) is ever replaced.
const PORTAGE_FILES: [(&str, &str, &str); 1] = [(
    "package.accept_keywords/patronus-addons",
    "# Add-on components",
    include_str!("../portage/patronus-addons"),
)];

/// Write the catalog's Portage settings under `portage_dir` (normally /etc/portage); returns the files written.
pub fn ensure_portage_settings(portage_dir: &std::path::Path) -> Vec<PathBuf> {
    let mut written = Vec::new();
    for (rel, marker, content) in PORTAGE_FILES {
        let path = portage_dir.join(rel);
        let Some(dir) = path.parent() else { continue };
        // package.use / package.accept_keywords may be a single file on a hand-made system: leave those alone
        if !dir.is_dir() {
            continue;
        }
        match std::fs::read_to_string(&path) {
            Ok(old) if old == content || !old.starts_with(marker) => continue,
            _ => {}
        }
        if std::fs::write(&path, content).is_ok() {
            written.push(path);
        }
    }
    written
}

/// The detached `emerge` run for a job (called by the root broker): output
/// to job-<id>.log, exit code to job-<id>.exit when it is done.
pub fn spawn_emerge(state_dir: &std::path::Path, job: i64, id: &str, action: &str) -> Result<()> {
    use std::os::unix::process::CommandExt;
    let repair = id == "portage" && action == "repair";
    let args = if repair {
        vec!["--sync".to_string()]
    } else {
        let c = find(id).ok_or_else(|| Error::Config(format!("no component {id:?}")))?;
        emerge_args(c, action).ok_or_else(|| {
            crate::lan::invalid(format!("action {action:?}: install, update or remove"))
        })?
    };
    let emerge = emerge_path().ok_or_else(|| {
        Error::Service("not a Portage system: emerge is not installed (501)".into())
    })?;
    ensure_portage_settings(std::path::Path::new("/etc/portage"));
    let dir = jobs_dir_of(state_dir);
    std::fs::create_dir_all(&dir).map_err(|e| Error::Config(format!("{}: {e}", dir.display())))?;
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755));
    }
    let log = dir.join(format!("job-{job}.log"));
    let exit = dir.join(format!("job-{job}.exit"));
    let _ = std::fs::remove_file(&exit);
    let pid = dir.join(format!("job-{job}.pid"));
    // repair: sync the tree; when the normal sync cannot run, fetch a snapshot
    let run = if repair {
        r#""$@" || emerge-webrsync"#
    } else {
        r#""$@""#
    };
    let script = format!(
        r#"log=$1; exit=$2; pid=$3; shift 3; echo $$ > "$pid"; chmod 644 "$log" "$pid" 2>/dev/null; {run} >"$log" 2>&1 </dev/null; echo $? > "$exit.tmp"; chmod 644 "$exit.tmp"; mv "$exit.tmp" "$exit""#
    );
    std::fs::File::create(&log).map_err(|e| Error::Config(format!("{}: {e}", log.display())))?;
    let mut cmd = std::process::Command::new("sh");
    cmd.arg("-c")
        .arg(script)
        .arg("sh")
        .arg(&log)
        .arg(&exit)
        .arg(&pid)
        .arg(&emerge)
        .args(&args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    // its own session: the job outlives the broker's connection and a restart of it
    unsafe {
        cmd.pre_exec(|| {
            nix::unistd::setsid()
                .map(|_| ())
                .map_err(std::io::Error::from)
        });
    }
    cmd.spawn()
        .map_err(|e| Error::Service(format!("starting emerge: {e}")))?;
    Ok(())
}

/// One job's state for a progress display: status (running/ok/failed), exit code and
/// the last lines of its log, plus whether the component's program exists now.
pub async fn job_status(store: &ConfigStore, id: i64) -> Result<Option<Value>> {
    settle_jobs(store, &NetPaths::default()).await;
    let Some(r) = sqlx::query(
        "SELECT component, action, status, started_at, finished_at, exit_code FROM package_jobs WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(store.pool()?)
    .await
    .map_err(|e| Error::Config(format!("read job: {e}")))?
    else {
        return Ok(None);
    };
    let component: String = r.get(0);
    let status: String = r.get(2);
    let log = job_log(store, id).await?.unwrap_or_default();
    let lines: Vec<&str> = log.lines().collect();
    let tail = lines[lines.len().saturating_sub(12)..].join("\n");
    let installed = find(&component).map(|c| which(c.binary).is_some());
    let result = match (status.as_str(), installed) {
        ("running", _) => "Installing...".to_string(),
        ("ok", Some(true)) => "Installed.".to_string(),
        ("ok", _) => {
            "The package was installed but its program was not found; check the log.".to_string()
        }
        _ => "The install failed; the last lines of the log are shown.".to_string(),
    };
    Ok(Some(json!({
        "id": id, "component": component, "action": r.get::<String,_>(1), "status": status,
        "started_at": r.get::<i64,_>(3), "finished_at": r.get::<Option<i64>,_>(4),
        "exit_code": r.get::<Option<i64>,_>(5), "installed": installed, "result": result, "tail": tail,
    })))
}

/// The last 64 KiB of a job's log.
pub async fn job_log(store: &ConfigStore, id: i64) -> Result<Option<String>> {
    let Some(r) = sqlx::query("SELECT log_path FROM package_jobs WHERE id = ?")
        .bind(id)
        .fetch_optional(store.pool()?)
        .await
        .map_err(|e| Error::Config(format!("read job: {e}")))?
    else {
        return Ok(None);
    };
    let path: String = r.get(0);
    let text = std::fs::read(&path).unwrap_or_default();
    let tail = &text[text.len().saturating_sub(65536)..];
    Ok(Some(String::from_utf8_lossy(tail).into_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_catalog_atoms_and_known_actions_reach_emerge() {
        let c = find("openvpn").unwrap();
        let i = emerge_args(c, "install").unwrap();
        assert_eq!(i.last().unwrap(), "net-vpn/openvpn");
        assert!(i.contains(&"--getbinpkg".to_string()) && i.contains(&"--noreplace".to_string()));
        assert!(emerge_args(c, "update")
            .unwrap()
            .contains(&"--update".to_string()));
        assert_eq!(emerge_args(c, "remove").unwrap()[0], "--depclean");
        assert!(emerge_args(c, "--sync").is_none() && emerge_args(c, "install; rm").is_none());
        assert!(find("net-vpn/openvpn").is_none() && find("../x").is_none());
        // catalog ids and binaries are unique and atoms are category/package
        let mut ids: Vec<_> = CATALOG.iter().map(|c| c.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), CATALOG.len());
        assert!(CATALOG
            .iter()
            .all(|c| c.atom.matches('/').count() == 1 && !c.atom.contains(' ')));
    }

    #[test]
    fn the_image_ships_the_same_portage_settings() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../gentoo/live-iso/project/portage");
        if !root.is_dir() {
            return; // a build context without the image tree
        }
        for (rel, _, content) in PORTAGE_FILES {
            let shipped = std::fs::read_to_string(root.join(rel)).unwrap_or_default();
            assert_eq!(
                shipped, content,
                "{rel} differs from crates/patronus-network/portage"
            );
        }
    }

    #[test]
    fn portage_settings_are_written_for_older_installs_and_never_over_a_users_file() {
        let d = tempfile::tempdir().unwrap();
        let kw = d.path().join("package.accept_keywords");
        let pu = d.path().join("package.use");
        std::fs::create_dir_all(&kw).unwrap();
        std::fs::create_dir_all(&pu).unwrap();
        let w = ensure_portage_settings(d.path());
        assert_eq!(w.len(), 1, "{w:?}");
        let k = std::fs::read_to_string(kw.join("patronus-addons")).unwrap();
        assert!(k.contains("<sys-cluster/keepalived-9999 **"), "{k}");
        // idempotent
        assert!(ensure_portage_settings(d.path()).is_empty());
        // an older copy of ours is refreshed; a file the user made under the same name is left alone
        std::fs::write(kw.join("patronus-addons"), "# Add-on components\nold\n").unwrap();
        assert_eq!(ensure_portage_settings(d.path()).len(), 1);
        std::fs::write(kw.join("patronus-addons"), "my own keywords\n").unwrap();
        assert!(ensure_portage_settings(d.path()).is_empty());
        assert_eq!(
            std::fs::read_to_string(kw.join("patronus-addons")).unwrap(),
            "my own keywords\n"
        );
        // a system whose package.use is one file: nothing is created
        let flat = tempfile::tempdir().unwrap();
        std::fs::write(flat.path().join("package.use"), "").unwrap();
        assert!(ensure_portage_settings(flat.path()).is_empty());
    }

    #[tokio::test]
    async fn overview_lists_every_component_and_start_needs_portage() {
        let store = std::sync::Arc::new(ConfigStore::open_in_memory().await.unwrap());
        let o = overview(&store).await.unwrap();
        assert_eq!(o["components"].as_array().unwrap().len(), CATALOG.len());
        let d = tempfile::tempdir().unwrap();
        let p = NetPaths::under(d.path());
        assert!(start(&store, &p, "nope", "install").await.is_err());
        assert!(start(&store, &p, "squid", "explode").await.is_err());
        if emerge_path().is_none() {
            let e = start(&store, &p, "squid", "install").await.unwrap_err();
            assert!(e.to_string().contains("not a Portage system"));
        }
    }

    #[test]
    fn portage_problems_name_the_missing_tree_and_clear_once_synced() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        std::fs::create_dir_all(r.join("etc/portage/repos.conf")).unwrap();
        std::os::unix::fs::symlink(
            "../../var/db/repos/gentoo/profiles/default/linux/amd64/23.0",
            r.join("etc/portage/make.profile"),
        )
        .unwrap();
        std::fs::write(
            r.join("etc/portage/repos.conf/p.conf"),
            "[patronus]\nlocation = /var/db/repos/patronus\n",
        )
        .unwrap();
        let p = portage_problems_at(r);
        assert_eq!(p.len(), 2, "{p:?}");
        assert!(p[0].contains("make.profile") && p[1].contains("'patronus'"));
        std::fs::create_dir_all(r.join("var/db/repos/gentoo/profiles/default/linux/amd64/23.0"))
            .unwrap();
        std::fs::create_dir_all(r.join("var/db/repos/patronus")).unwrap();
        assert!(portage_problems_at(r).is_empty());
    }

    #[test]
    fn failed_job_reasons_are_plain_and_ansi_is_dropped() {
        let log = "\x1b[32m * x\x1b[0m\n!!! /etc/portage/make.profile is not a symlink and will probably prevent most merges.\n";
        assert!(explain(&strip_ansi(log)).contains("Repair Portage configuration"));
        assert_eq!(strip_ansi("\x1b[32mhi\x1b[39;49;00m"), "hi");
        assert!(explain("Could not resolve host: x").contains("package servers"));
        assert!(explain("boom\n\n").contains("boom"));
        let d = tempfile::tempdir().unwrap();
        assert_eq!(jobs_dir_of(&d.path().join("net")), d.path().join("pkgjobs"));
    }
}
