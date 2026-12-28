//! The sync-link service (`patronus ha-link @/etc/patronus-ha/link.args`): copies the owner's DHCP lease database to the standby, and
//! the owner's WAN lease record, over the signed transport of [`crate::ha_link`]. It runs on BOTH members all the time and needs no
//! capability at all (files and a TCP port above 1023): the strictest unit of the HA set.
//!
//! * the member whose state file says MASTER sends: its dnsmasq lease file whenever it changed (and every 10 s anyway, so a standby
//!   that restarted is current within seconds), and its WAN lease record (written by `patronus ha-wan record`) likewise;
//! * every member listens; what arrives is kept under `recv_dir` (newest generation wins, see `ha_link::store`);
//! * every second it renders the reservations file of the dnsmasq `dhcp-hostsdir` from the copy and the member's own lease file
//!   ([`crate::ha_dhcp_sync::reservations`]); dnsmasq reads the file by itself (inotify), nothing is signalled or restarted.
//!
//! Arguments: `key=value` lines: `listen=ADDR:PORT peer=ADDR:PORT secret_file=PATH leases=PATH hosts_dir=DIR recv=DIR state=PATH
//! wan_record=PATH` (the last is optional). The role comes from the state file the keepalived notify script writes.

use crate::ha_dhcp_sync as ds;
use crate::ha_link as link;
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Where the unit reads its arguments (written by the HA v2 applier, group `patronus-ha`).
pub const ARGS_FILE: &str = "/etc/patronus-ha/link.args";
pub const SECRET_FILE: &str = "/etc/patronus-ha/link.secret";
/// The directory dnsmasq watches (`dhcp-hostsdir`); persistent, so dnsmasq finds it at any boot order.
pub const HOSTS_DIR: &str = "/var/lib/patronus-ha/dhcp-hosts.d";
pub const RECV_DIR: &str = "/var/lib/patronus-ha/link-recv";
pub const STATE_FILE: &str = "/run/patronus/ha-state";

/// Pure: the `key=value` lines of [`ARGS_FILE`] for a member that listens on `own` and sends to `peer` (both `ADDR`; the port is
/// [`link::PORT`]).
pub fn args_text(
    own: std::net::IpAddr,
    peer: std::net::IpAddr,
    wan_record: Option<&str>,
) -> String {
    let mut s = format!(
        "# Managed by Patronus (HA v2). Do not edit.\nlisten={}\npeer={}\nsecret_file={SECRET_FILE}\nleases={}\nhosts_dir={HOSTS_DIR}\nrecv={RECV_DIR}\nstate={STATE_FILE}\n",
        SocketAddr::new(own, link::PORT),
        SocketAddr::new(peer, link::PORT),
        crate::lan::DNSMASQ_LEASES,
    );
    if let Some(w) = wan_record {
        s.push_str(&format!("wan_record={w}\n"));
    }
    s
}

#[derive(Debug, Clone)]
pub struct Args {
    pub listen: SocketAddr,
    pub peer: Option<SocketAddr>,
    pub secret: Vec<u8>,
    pub leases: PathBuf,
    pub hosts_dir: PathBuf,
    pub recv: PathBuf,
    pub state: PathBuf,
    pub wan_record: Option<PathBuf>,
}

impl Args {
    pub fn parse(lines: impl Iterator<Item = String>) -> Result<Args, String> {
        let mut kv = std::collections::HashMap::new();
        for l in lines {
            let l = l.trim().to_string();
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            let (k, v) = l.split_once('=').ok_or(format!("`{l}` is not key=value"))?;
            kv.insert(k.to_string(), v.to_string());
        }
        let get = |k: &str| kv.get(k).cloned().ok_or(format!("missing {k}="));
        let addr = |k: &str| -> Result<SocketAddr, String> {
            get(k)?
                .parse()
                .map_err(|_| format!("{k}= is not ADDRESS:PORT"))
        };
        let secret = std::fs::read_to_string(get("secret_file")?)
            .map_err(|e| format!("secret_file: {e}"))?;
        let secret = secret.trim().as_bytes().to_vec();
        if secret.is_empty() {
            return Err("secret_file is empty".into());
        }
        Ok(Args {
            listen: addr("listen")?,
            peer: kv
                .get("peer")
                .map(|p| {
                    p.parse()
                        .map_err(|_| "peer= is not ADDRESS:PORT".to_string())
                })
                .transpose()?,
            secret,
            leases: PathBuf::from(get("leases")?),
            hosts_dir: PathBuf::from(get("hosts_dir")?),
            recv: PathBuf::from(get("recv")?),
            state: PathBuf::from(get("state")?),
            wan_record: kv.get("wan_record").map(PathBuf::from),
        })
    }
}

fn is_master(state: &Path) -> bool {
    std::fs::read_to_string(state)
        .ok()
        .and_then(|s| {
            s.split_whitespace()
                .next()
                .map(|w| w.eq_ignore_ascii_case("master"))
        })
        .unwrap_or(false)
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Write `content` to `path` atomically unless it already holds exactly that. The temp name starts with a dot (dnsmasq ignores it).
pub fn write_if_changed(path: &Path, content: &str) -> std::io::Result<bool> {
    if std::fs::read_to_string(path).ok().as_deref() == Some(content) {
        return Ok(false);
    }
    let dir = path.parent().unwrap_or(Path::new("."));
    let tmp = dir.join(format!(
        ".{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("f")
    ));
    std::fs::write(&tmp, content)?;
    std::fs::set_permissions(&tmp, std::os::unix::fs::PermissionsExt::from_mode(0o644))?;
    std::fs::rename(&tmp, path)?;
    Ok(true)
}

/// One pass of the member's side: render the reservations from the received copy. Returns whether the file changed.
pub fn render_reservations(a: &Args, now: u64) -> std::io::Result<bool> {
    let copied =
        std::fs::read_to_string(link::record_path(&a.recv, link::KIND_DHCP)).unwrap_or_default();
    let own = std::fs::read_to_string(&a.leases).unwrap_or_default();
    let text = ds::reservations(&ds::parse_leases(&copied), &ds::parse_leases(&own), now);
    std::fs::create_dir_all(&a.hosts_dir)?;
    write_if_changed(&a.hosts_dir.join("synced"), &text)
}

/// Run until `stop`. Blocking.
pub fn run(a: Args, stop: Arc<AtomicBool>) -> Result<(), String> {
    std::fs::create_dir_all(&a.recv).map_err(|e| format!("{}: {e}", a.recv.display()))?;
    let listener = TcpListener::bind(a.listen).map_err(|e| format!("bind {}: {e}", a.listen))?;
    let (s2, secret, recv) = (stop.clone(), a.secret.clone(), a.recv.clone());
    let server = std::thread::spawn(move || link::serve(listener, secret, recv, &s2, |_| {}));
    let mut last_dhcp: Option<String> = None;
    let mut last_wan: Option<String> = None;
    let mut last_push = Instant::now() - Duration::from_secs(3600);
    while !stop.load(Ordering::SeqCst) {
        if let Err(e) = render_reservations(&a, now_secs()) {
            eprintln!("ha-link: reservations: {e}");
        }
        if let (Some(peer), true) = (a.peer, is_master(&a.state)) {
            let due = last_push.elapsed() >= Duration::from_secs(10);
            let mut pushed = false;
            let dhcp = std::fs::read_to_string(&a.leases).unwrap_or_default();
            if due || ds::changed(last_dhcp.as_deref(), &dhcp) {
                let f = link::Frame {
                    kind: link::KIND_DHCP.into(),
                    generation: link::now_generation(),
                    body: dhcp.clone().into_bytes(),
                };
                match link::send(peer, &a.secret, &f, Duration::from_millis(800)) {
                    Ok(()) => last_dhcp = Some(dhcp),
                    Err(e) => eprintln!("ha-link: send dhcp: {e}"),
                }
                pushed = true;
            }
            if let Some(w) = &a.wan_record {
                let rec = std::fs::read_to_string(w).unwrap_or_default();
                if !rec.is_empty() && (due || ds::changed(last_wan.as_deref(), &rec)) {
                    let f = link::Frame {
                        kind: link::KIND_WAN.into(),
                        generation: link::now_generation(),
                        body: rec.clone().into_bytes(),
                    };
                    match link::send(peer, &a.secret, &f, Duration::from_millis(800)) {
                        Ok(()) => last_wan = Some(rec),
                        Err(e) => eprintln!("ha-link: send wan lease: {e}"),
                    }
                    pushed = true;
                }
            }
            if pushed && due {
                last_push = Instant::now();
            }
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    let _ = server.join();
    Ok(())
}

static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn on_term(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

/// `patronus ha-link @FILE`: parse the arguments file and serve until SIGTERM/SIGINT.
pub fn main_file(file: &str) -> Result<(), String> {
    let text = std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
    let a = Args::parse(text.lines().map(String::from))?;
    // SAFETY: the handler only stores to an atomic
    unsafe {
        libc::signal(libc::SIGTERM, on_term as *const () as usize);
        libc::signal(libc::SIGINT, on_term as *const () as usize);
    }
    // `run` wants an Arc; a watcher thread turns the static flag into it
    let stop = Arc::new(AtomicBool::new(false));
    let s2 = stop.clone();
    std::thread::spawn(move || {
        while !STOP.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(100));
        }
        s2.store(true, Ordering::SeqCst);
    });
    run(a, stop)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(d: &Path) -> Args {
        Args {
            listen: "127.0.0.1:0".parse().unwrap(),
            peer: None,
            secret: b"k".to_vec(),
            leases: d.join("leases"),
            hosts_dir: d.join("hosts.d"),
            recv: d.join("recv"),
            state: d.join("state"),
            wan_record: None,
        }
    }

    #[test]
    fn the_applier_text_parses_back() {
        let d = tempfile::tempdir().unwrap();
        let t = args_text(
            "10.0.0.2".parse().unwrap(),
            "10.0.0.3".parse().unwrap(),
            None,
        );
        assert!(t.contains("listen=10.0.0.2:7003") && t.contains("peer=10.0.0.3:7003"));
        assert!(t.contains(&format!("hosts_dir={HOSTS_DIR}")));
        // the secret file is the only thing that has to exist for the lines to parse
        let sf = d.path().join("s");
        std::fs::write(&sf, "x\n").unwrap();
        let t = t.replace(SECRET_FILE, sf.to_str().unwrap());
        assert!(Args::parse(t.lines().map(String::from)).is_ok());
    }

    #[test]
    fn arguments_are_parsed_and_a_missing_one_is_named() {
        let d = tempfile::tempdir().unwrap();
        let sf = d.path().join("secret");
        std::fs::write(&sf, "s3\n").unwrap();
        let ok = Args::parse(
            format!(
                "listen=10.0.0.2:7003\npeer=10.0.0.3:7003\nsecret_file={}\nleases=/l\nhosts_dir=/h\nrecv=/r\nstate=/s\n",
                sf.display()
            )
            .lines()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(ok.secret, b"s3");
        assert_eq!(ok.peer, Some("10.0.0.3:7003".parse().unwrap()));
        let err = Args::parse("listen=10.0.0.2:7003".lines().map(String::from)).unwrap_err();
        assert!(
            err.contains("secret_file") || err.contains("missing"),
            "{err}"
        );
    }

    #[test]
    fn the_standby_writes_reservations_from_the_copy_and_only_when_they_change() {
        let d = tempfile::tempdir().unwrap();
        let a = args(d.path());
        let f = link::Frame {
            kind: link::KIND_DHCP.into(),
            generation: 5,
            body: b"9999999999 aa:bb:cc:dd:ee:01 10.77.0.100 laptop *\n".to_vec(),
        };
        assert!(link::store(&a.recv, &f).unwrap());
        assert!(render_reservations(&a, 10).unwrap());
        let text = std::fs::read_to_string(a.hosts_dir.join("synced")).unwrap();
        assert!(text.contains("aa:bb:cc:dd:ee:01,10.77.0.100,laptop"));
        assert!(!render_reservations(&a, 11).unwrap(), "unchanged: no write");
        // the client renewed here: the member holds the lease itself, the reservation goes
        std::fs::write(
            &a.leases,
            "9999999999 aa:bb:cc:dd:ee:01 10.77.0.100 laptop *\n",
        )
        .unwrap();
        assert!(render_reservations(&a, 12).unwrap());
        let text = std::fs::read_to_string(a.hosts_dir.join("synced")).unwrap();
        assert!(!text.contains("ee:01"));
    }

    #[test]
    fn the_role_comes_from_the_state_file() {
        let d = tempfile::tempdir().unwrap();
        let s = d.path().join("state");
        assert!(!is_master(&s));
        std::fs::write(&s, "MASTER 1\n").unwrap();
        assert!(is_master(&s));
        std::fs::write(&s, "BACKUP 2\n").unwrap();
        assert!(!is_master(&s));
    }
}
