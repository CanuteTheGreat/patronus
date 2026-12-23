//! Syslog (USE=syslog): forward the system log to remote collectors and
//! read the local log from the web UI.
//!
//! Patronus owns one rsyslog drop-in, `/etc/rsyslog.d/50-patronus.conf`
//! (Gentoo `app-admin/rsyslog`, Debian rsyslog), with one `omfwd` action per
//! enabled target (UDP, or TCP with a disk-assisted-free in-memory queue so a
//! collector outage does not block the logger). The candidate file is checked
//! with `rsyslogd -N1` before it replaces the live one, and rsyslog is
//! restarted only when the file changed. The main `rsyslog.conf` must include
//! `/etc/rsyslog.d`; if it does not, apply fails with that message rather
//! than pretending to forward.
//!
//! Without rsyslog, the embedded tier's busybox syslogd is the backend
//! (its launcher `/usr/libexec/patronus/syslogd` is the contract): Patronus
//! owns `/etc/patronus/syslogd-remote.conf`, one `host:port` per line, which
//! the launcher turns into `syslogd -L -R host:port ...`, and restarts the
//! `patronus-syslogd` service when it changes. busybox forwards over UDP
//! only (a TCP collector is refused, never silently sent over UDP) and has
//! no per-destination severity filter (every severity is forwarded; the
//! apply report says so).

use crate::lan::{self, LanEnv, ManagedFile};
use crate::svc::{self, Coll, Field, Kind, Spec, Svc};
use async_trait::async_trait;
use patronus_config::applier::{Applier, ApplyReport, Phase};
use patronus_config::store::ConfigStore;
use patronus_core::{Error, Result};
use serde_json::{json, Value};

pub const CONF: &str = "/etc/rsyslog.d/50-patronus.conf";
pub const BIN: &str = "/usr/sbin/rsyslogd";
pub const SERVICE: &str = "rsyslog";

/// busybox syslogd backend (embedded tier): the image's launcher, the file it
/// reads the remote collectors from, and the service that runs it.
pub const BB_LAUNCHER: &str = "/usr/libexec/patronus/syslogd";
pub const BB_CONF: &str = "/etc/patronus/syslogd-remote.conf";
pub const BB_SERVICE: &str = "patronus-syslogd";

/// The system log viewer (`/logs`) reads the priority from each line. busybox syslogd writes
/// `facility.level` itself; on the standard tier Patronus configures the installed logger to write
/// a second file (`logview.managed_file`) in the same shape, next to the distribution's own.
pub const PRIO_RSYSLOG_CONF: &str = "/etc/rsyslog.d/40-patronus-priority.conf";
pub const PRIO_SYSLOGNG_CONF: &str = "/etc/syslog-ng/conf.d/patronus-priority.conf";
pub const PRIO_SYSKLOGD_CONF: &str = "/etc/syslog.d/patronus-priority.conf";
pub const PRIO_LOGROTATE_CONF: &str = "/etc/logrotate.d/patronus-system";

/// Which system logger is installed (the router tier's busybox first).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Logger {
    Busybox,
    Rsyslog,
    SyslogNg,
    Sysklogd,
}

pub fn logger_kind(env: &LanEnv) -> Option<Logger> {
    if env.has_binary(BB_LAUNCHER) {
        Some(Logger::Busybox)
    } else if env.has_binary(BIN) {
        Some(Logger::Rsyslog)
    } else if env.has_binary("/usr/sbin/syslog-ng") {
        Some(Logger::SyslogNg)
    } else if env.has_binary("/usr/sbin/syslogd") {
        Some(Logger::Sysklogd)
    } else {
        None
    }
}

/// rsyslog drop-in: `<time> <host> <facility>.<severity> <tag> <text>`.
pub fn render_prio_rsyslog(file: &str) -> String {
    let mut c = lan::header("#", "rsyslog: system log with the priority in every line");
    c.push_str(&format!(
        "template(name=\"PatronusSystemLog\" type=\"string\" string=\"%timegenerated:::date-rfc3339% %hostname% %syslogfacility-text%.%syslogseverity-text% %syslogtag%%msg:::sp-if-no-1st-sp%%msg:::drop-last-lf%\\n\")\n\
         *.* action(type=\"omfile\" file=\"{file}\" template=\"PatronusSystemLog\" createDirs=\"on\" dirCreateMode=\"0755\" fileCreateMode=\"0640\")\n"
    ));
    c
}

/// syslog-ng drop-in; `source` is the name the main configuration gives its system source.
pub fn render_prio_syslogng(file: &str, source: &str) -> String {
    let mut c = lan::header("#", "syslog-ng: system log with the priority in every line");
    c.push_str(&format!(
        "destination d_patronus_system {{ file(\"{file}\" create-dirs(yes) dir-perm(0755) perm(0640)\n\
         \ttemplate(\"${{ISODATE}} ${{HOST}} ${{FACILITY}}.${{LEVEL}} ${{PROGRAM}}[${{PID}}]: ${{MESSAGE}}\\n\")); }};\n\
         log {{ source({source}); destination(d_patronus_system); }};\n"
    ));
    c
}

/// sysklogd (troglobit) drop-in: its RFC 5424 file format carries `<PRI>`.
pub fn render_prio_sysklogd(file: &str) -> String {
    let mut c = lan::header("#", "sysklogd: system log with the priority in every line");
    c.push_str(&format!("*.*\t{file}\t;RFC5424\n"));
    c
}

/// Rotation for the managed file: the viewer reads `.1`; older ones are compressed (not read).
pub fn render_prio_logrotate(file: &str, rotate: u32) -> String {
    let mut c = lan::header("#", "logrotate: system log");
    c.push_str(&format!(
        "{file} {{\n\tsize 20M\n\trotate {}\n\tmissingok\n\tnotifempty\n\tdelaycompress\n\tcompress\n\tcopytruncate\n}}\n",
        rotate.max(1)
    ));
    c
}

/// Name of the system source in a syslog-ng main configuration (`source s_sys { ... };`).
pub fn syslogng_source(main_conf: &str) -> Option<String> {
    main_conf.lines().find_map(|l| {
        let l = l.trim();
        let r = l.strip_prefix("source ")?;
        let name: String = r
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '-')
            .collect();
        (!name.is_empty()).then_some(name)
    })
}

/// Which system logger forwards: rsyslog when installed, else the embedded
/// tier's busybox syslogd (when its launcher exists).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    Rsyslog,
    Busybox,
}

pub fn backend(env: &LanEnv) -> Option<Backend> {
    if env.has_binary(BIN) {
        Some(Backend::Rsyslog)
    } else if env.has_binary(BB_LAUNCHER) {
        Some(Backend::Busybox)
    } else {
        None
    }
}

const SEVERITIES: &[&str] = &[
    "debug", "info", "notice", "warning", "err", "crit", "alert", "emerg",
];

static TARGET_FIELDS: [Field; 6] = [
    Field::new("host", "Collector host", Kind::Host)
        .req()
        .help("IP address or name of the syslog server"),
    Field::new("port", "Port", Kind::Int(1, 65535)).def("514"),
    Field::new("proto", "Protocol", Kind::Select(&["udp", "tcp"])).def("udp"),
    Field::new(
        "severity",
        "Forward from severity",
        Kind::Select(SEVERITIES),
    )
    .def("info")
    .help("this severity and everything more serious"),
    Field::new("enabled", "Enabled", Kind::Bool).def("1"),
    Field::new("description", "Description", Kind::Text),
];

static SPEC: Spec = Spec {
    slug: "syslog",
    title: "Syslog",
    blurb: "Forward the system log to remote syslog collectors and read the local log. With \
            rsyslog, targets are written to /etc/rsyslog.d/50-patronus.conf and rsyslog is \
            restarted when they change; on the embedded tier busybox syslogd forwards them over \
            UDP (every severity).",
    applier: "syslog",
    fields: &[],
    colls: &[Coll {
        key: "targets",
        title: "Remote collectors",
        table: "syslog_targets",
        fields: &TARGET_FIELDS,
        unique: None,
    }],
    actions: &[("test", "Send a test message")],
};

pub struct SyslogSvc;

#[async_trait]
impl Svc for SyslogSvc {
    fn spec(&self) -> &'static Spec {
        &SPEC
    }

    async fn action(&self, _store: &ConfigStore, name: &str, _body: &Value) -> Result<Value> {
        if name != "test" {
            return Err(Error::Config(format!(
                "Invalid request: no action {name:?}"
            )));
        }
        let msg = format!("Patronus syslog test message {}", lan::now());
        let out = std::process::Command::new("logger")
            .args(["-t", "patronus-test", "-p", "user.notice", &msg])
            .output()
            .map_err(|e| Error::Service(format!("logger: {e}")))?;
        if !out.status.success() {
            return Err(Error::Service(format!(
                "logger failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(json!({"sent": msg}))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub proto: String,
    pub severity: String,
}

pub async fn targets(store: &ConfigStore) -> Result<Vec<Target>> {
    let rows = svc::raw_rows(store, &SPEC.colls[0]).await?;
    Ok(rows
        .iter()
        .filter(|r| lan::flag(r["enabled"].as_str().unwrap_or("")))
        .map(|r| Target {
            host: r["host"].as_str().unwrap_or("").into(),
            port: r["port"]
                .as_str()
                .and_then(|p| p.parse().ok())
                .unwrap_or(514),
            proto: r["proto"].as_str().unwrap_or("udp").into(),
            severity: r["severity"].as_str().unwrap_or("info").into(),
        })
        .collect())
}

/// The drop-in file.
pub fn render(t: &[Target]) -> String {
    let mut c = lan::header("#", "rsyslog: remote forwarding");
    if t.is_empty() {
        c.push_str("# no remote collectors configured\n");
        return c;
    }
    for x in t {
        let queue = if x.proto == "tcp" {
            " action.resumeRetryCount=\"-1\" queue.type=\"LinkedList\" queue.size=\"10000\" queue.dequeueBatchSize=\"100\""
        } else {
            ""
        };
        c.push_str(&format!(
            "*.{} action(type=\"omfwd\" target=\"{}\" port=\"{}\" protocol=\"{}\"{queue})\n",
            x.severity, x.host, x.port, x.proto
        ));
    }
    c
}

/// The busybox syslogd collector list (`BB_CONF`): one `host:port` per
/// line (`[v6]:port` for IPv6), read by the launcher as `-R` arguments.
pub fn render_busybox(t: &[Target]) -> String {
    let mut c = lan::header("#", "busybox syslogd: remote collectors, UDP");
    if t.is_empty() {
        c.push_str("# no remote collectors configured\n");
    }
    for x in t {
        if x.host.contains(':') {
            c.push_str(&format!("[{}]:{}\n", x.host, x.port));
        } else {
            c.push_str(&format!("{}:{}\n", x.host, x.port));
        }
    }
    c
}

/// Targets busybox syslogd cannot honour: TCP is refused (busybox sends UDP
/// only), a severity filter is a warning (busybox forwards every severity).
pub fn busybox_limits(t: &[Target]) -> Result<Vec<String>> {
    if let Some(x) = t.iter().find(|x| x.proto != "udp") {
        return Err(Error::Config(format!(
            "Invalid request: collector {}:{} is set to {}, but this device's system logger \
             (busybox syslogd) forwards over UDP only; choose udp",
            x.host,
            x.port,
            x.proto.to_uppercase()
        )));
    }
    Ok(t.iter()
        .filter(|x| x.severity != "debug")
        .map(|x| {
            format!(
                "collector {}:{}: busybox syslogd has no per-collector severity filter, so every \
                 severity is forwarded (not only {} and above)",
                x.host, x.port, x.severity
            )
        })
        .collect())
}

/// Does the main rsyslog config read `/etc/rsyslog.d`?
pub fn includes_dropins(main_conf: &str) -> bool {
    main_conf
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .any(|l| l.contains("/etc/rsyslog.d"))
}

/// Last lines of the local system log: the log file rsyslog writes, else the journal.
pub fn recent_log(env: &LanEnv, n: usize) -> Vec<String> {
    for f in ["/var/log/syslog", "/var/log/messages"] {
        let p = env.path(f);
        if p.exists() {
            let v = svc::tail_lines(&p, n);
            if !v.is_empty() {
                return v;
            }
        }
    }
    if env.root == std::path::Path::new("/") {
        if let Ok(o) = std::process::Command::new("journalctl")
            .args(["-n", &n.to_string(), "--no-pager", "-o", "short"])
            .output()
        {
            if o.status.success() {
                return String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .map(String::from)
                    .collect();
            }
        }
    }
    Vec::new()
}

#[derive(Clone, Default)]
pub struct SyslogApplier {
    env: LanEnv,
}

impl SyslogApplier {
    pub fn new(env: LanEnv) -> Self {
        Self { env }
    }

    /// busybox syslogd: write the collector list, restart the logger when it
    /// changed (or is not running while collectors are configured).
    fn apply_busybox(&self, t: &[Target], mut rep: ApplyReport) -> Result<ApplyReport> {
        let managed = lan::is_managed(&self.env, BB_CONF);
        if t.is_empty() && !managed {
            rep.applied("no syslog forwarding configured (busybox syslogd untouched)");
            return Ok(rep);
        }
        for w in busybox_limits(t)? {
            rep.warn(w);
        }
        let changed = lan::install(
            &self.env,
            &ManagedFile {
                path: BB_CONF,
                content: render_busybox(t),
                mode: 0o644,
                group: None,
                check: None,
            },
        )?;
        if changed {
            rep.applied(format!("wrote {BB_CONF}"));
        }
        if changed || (!t.is_empty() && !self.env.services.is_running(BB_SERVICE)) {
            self.env.services.restart(BB_SERVICE)?;
            rep.applied(format!("{BB_SERVICE} restarted"));
        }
        rep.applied(format!(
            "{} remote syslog target(s) (busybox syslogd, UDP)",
            t.len()
        ));
        Ok(rep)
    }

    /// Standard tier: make the installed logger write the viewer's file with the priority in every
    /// line (`logview.manage_logger`). Nothing is written when no such logger is installed (the router
    /// tier's busybox syslogd already writes `facility.level`).
    async fn apply_priority_format(
        &self,
        store: &ConfigStore,
        rep: &mut ApplyReport,
    ) -> Result<()> {
        let s = patronus_config::logview::resolve(Some(store)).await;
        if !s.manage_logger {
            return Ok(());
        }
        let (conf, content, service, check): (
            &'static str,
            String,
            &str,
            Option<Vec<&'static str>>,
        ) = match logger_kind(&self.env) {
            Some(Logger::Rsyslog) => {
                let main =
                    std::fs::read_to_string(self.env.path("/etc/rsyslog.conf")).unwrap_or_default();
                if !includes_dropins(&main) {
                    rep.warn(
                            "/etc/rsyslog.conf does not include /etc/rsyslog.d: the system log page cannot read priorities \
                             (add `$IncludeConfig /etc/rsyslog.d/*.conf`)"
                                .to_string(),
                        );
                    return Ok(());
                }
                (
                    PRIO_RSYSLOG_CONF,
                    render_prio_rsyslog(&s.managed_file),
                    SERVICE,
                    Some(vec![BIN, "-N1", "-f", "{}"]),
                )
            }
            Some(Logger::SyslogNg) => {
                let main = std::fs::read_to_string(self.env.path("/etc/syslog-ng/syslog-ng.conf"))
                    .unwrap_or_default();
                let Some(src) = syslogng_source(&main) else {
                    rep.warn("no source found in /etc/syslog-ng/syslog-ng.conf: the system log page cannot read priorities".to_string());
                    return Ok(());
                };
                if !main.contains("conf.d") {
                    rep.warn("/etc/syslog-ng/syslog-ng.conf does not include conf.d: the system log page cannot read priorities".to_string());
                    return Ok(());
                }
                (
                    PRIO_SYSLOGNG_CONF,
                    render_prio_syslogng(&s.managed_file, &src),
                    "syslog-ng",
                    None,
                )
            }
            Some(Logger::Sysklogd) => (
                PRIO_SYSKLOGD_CONF,
                render_prio_sysklogd(&s.managed_file),
                "sysklogd",
                None,
            ),
            _ => return Ok(()),
        };
        let changed = lan::install(
            &self.env,
            &ManagedFile {
                path: conf,
                content,
                mode: 0o644,
                group: None,
                check,
            },
        )?;
        if changed {
            rep.applied(format!(
                "wrote {conf} (system log with priorities in {})",
                s.managed_file
            ));
            // The viewer's file is a side feature: a logger that cannot be restarted (no init in a
            // container, service not enabled) must not fail the whole syslog apply.
            match self.env.services.restart(service) {
                Ok(()) => rep.applied(format!("{service} restarted")),
                Err(e) => rep.warn(format!(
                    "{service} not restarted ({e}): the system log page uses the new format after its next start"
                )),
            }
        }
        if self.env.path("/etc/logrotate.d").is_dir()
            && lan::install(
                &self.env,
                &ManagedFile {
                    path: PRIO_LOGROTATE_CONF,
                    content: render_prio_logrotate(&s.managed_file, s.rotated_files),
                    mode: 0o644,
                    group: None,
                    check: None,
                },
            )?
        {
            rep.applied(format!("wrote {PRIO_LOGROTATE_CONF}"));
        }
        Ok(())
    }
}

#[async_trait]
impl Applier for SyslogApplier {
    fn name(&self) -> &'static str {
        "syslog"
    }

    fn phase(&self) -> Phase {
        Phase::Services
    }

    async fn apply(&self, store: &ConfigStore) -> Result<ApplyReport> {
        let mut rep = ApplyReport::default();
        let t = targets(store).await?;
        self.apply_priority_format(store, &mut rep).await?;
        if backend(&self.env) == Some(Backend::Busybox) {
            return self.apply_busybox(&t, rep);
        }
        let managed = lan::is_managed(&self.env, CONF);
        if t.is_empty() && !managed {
            rep.applied("no syslog forwarding configured (rsyslog untouched)");
            return Ok(rep);
        }
        if !self.env.has_binary(BIN) {
            return Err(Error::Service(
                "syslog forwarding needs rsyslog but /usr/sbin/rsyslogd is not installed \
                 (emerge app-admin/rsyslog, USE=syslog)"
                    .into(),
            )
            .tag_missing("rsyslog"));
        }
        let main = std::fs::read_to_string(self.env.path("/etc/rsyslog.conf")).unwrap_or_default();
        if !t.is_empty() && !includes_dropins(&main) {
            return Err(Error::Service(
                "/etc/rsyslog.conf does not include /etc/rsyslog.d (add \
                 `$IncludeConfig /etc/rsyslog.d/*.conf`); forwarding would not take effect"
                    .into(),
            ));
        }
        let changed = lan::install(
            &self.env,
            &ManagedFile {
                path: CONF,
                content: render(&t),
                mode: 0o644,
                group: None,
                // an empty file (no targets) has no action: rsyslogd refuses it, so only check real ones
                check: (!t.is_empty()).then(|| vec![BIN, "-N1", "-f", "{}"]),
            },
        )?;
        if changed {
            rep.applied(format!("wrote {CONF}"));
        }
        let running = self.env.services.is_running(SERVICE);
        if changed || (!t.is_empty() && !running) {
            self.env.services.restart(SERVICE)?;
            rep.applied(format!("{SERVICE} restarted"));
        }
        rep.applied(format!("{} remote syslog target(s)", t.len()));
        Ok(rep)
    }

    async fn render(&self, store: &ConfigStore) -> Result<String> {
        let t = targets(store).await?;
        if backend(&self.env) == Some(Backend::Busybox) {
            return Ok(format!(
                "## {BB_CONF} (busybox syslogd)\n{}",
                render_busybox(&t)
            ));
        }
        Ok(format!("## {CONF}\n{}", render(&t)))
    }

    async fn status(&self, store: &ConfigStore) -> Result<Value> {
        let t = targets(store).await?;
        let b = backend(&self.env);
        let (service, conf) = match b {
            Some(Backend::Busybox) => (BB_SERVICE, BB_CONF),
            _ => (SERVICE, CONF),
        };
        Ok(json!({
            "backend": match b { Some(Backend::Rsyslog) => "rsyslog", Some(Backend::Busybox) => "busybox", None => "none" },
            "installed": b.is_some(),
            "running": self.env.services.is_running(service),
            "managed_file": lan::is_managed(&self.env, conf),
            "forwarding_to": t.iter().map(|x| if b == Some(Backend::Busybox) {
                format!("{}:{}/udp (all severities)", x.host, x.port)
            } else {
                format!("{}:{}/{} (>= {})", x.host, x.port, x.proto, x.severity)
            }).collect::<Vec<_>>(),
            "recent_log": recent_log(&self.env, 40),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lan::testutil::{self, read};
    use crate::lan::ServiceControl;

    async fn add(s: &ConfigStore, body: Value) -> Result<i64> {
        svc::save_row(s, &SPEC.colls[0], None, &body).await
    }

    #[test]
    fn drop_in_has_one_action_per_target() {
        let c = render(&[
            Target {
                host: "10.0.0.5".into(),
                port: 514,
                proto: "udp".into(),
                severity: "warning".into(),
            },
            Target {
                host: "log.example.com".into(),
                port: 6514,
                proto: "tcp".into(),
                severity: "info".into(),
            },
        ]);
        assert!(c.contains(
            "*.warning action(type=\"omfwd\" target=\"10.0.0.5\" port=\"514\" protocol=\"udp\")"
        ));
        assert!(c.contains("*.info action(type=\"omfwd\" target=\"log.example.com\" port=\"6514\" protocol=\"tcp\" action.resumeRetryCount=\"-1\""));
        assert!(includes_dropins("$IncludeConfig /etc/rsyslog.d/*.conf\n"));
        assert!(!includes_dropins(
            "# $IncludeConfig /etc/rsyslog.d/*.conf\n"
        ));
    }

    #[tokio::test]
    async fn targets_are_validated_stored_written_and_removed() {
        let t = testutil::env(&[BIN]);
        let s = testutil::store().await;
        std::fs::create_dir_all(t.env.path("/etc/rsyslog.d")).unwrap();
        std::fs::write(
            t.env.path("/etc/rsyslog.conf"),
            "$IncludeConfig /etc/rsyslog.d/*.conf\n",
        )
        .unwrap();
        let a = SyslogApplier::new(t.env.clone());
        // nothing configured, nothing touched
        a.apply(&s).await.unwrap();
        assert!(!t.env.has_binary(CONF));
        for bad in [
            json!({"host": "x y"}),
            json!({"host": "1.2.3.4", "port": 0}),
            json!({"host": "1.2.3.4", "proto": "icmp"}),
            json!({"host": "1.2.3.4", "severity": "loud"}),
            json!({"host": "1.2.3.4\n*.* action(type=\"omprog\")"}),
            json!({}),
        ] {
            assert!(add(&s, bad.clone()).await.is_err(), "accepted {bad}");
        }
        let id = add(
            &s,
            json!({"host": "192.0.2.9", "port": 5140, "severity": "warning"}),
        )
        .await
        .unwrap();
        a.apply(&s).await.unwrap();
        let c = read(&t, CONF);
        assert!(c.contains(
            "*.warning action(type=\"omfwd\" target=\"192.0.2.9\" port=\"5140\" protocol=\"udp\")"
        ));
        assert!(t.services.is_running(SERVICE));
        let before = t.services.log.lock().unwrap().len();
        a.apply(&s).await.unwrap();
        assert_eq!(
            t.services.log.lock().unwrap().len(),
            before,
            "unchanged apply must not restart"
        );
        svc::delete_row(&s, &SPEC.colls[0], id).await.unwrap();
        a.apply(&s).await.unwrap();
        assert!(!read(&t, CONF).contains("omfwd"));
        assert!(
            t.services.log.lock().unwrap().len() > before,
            "removal restarts rsyslog"
        );
    }

    #[tokio::test]
    async fn busybox_backend_writes_udp_collectors_and_refuses_tcp() {
        let t = testutil::env(&[BB_LAUNCHER]);
        let s = testutil::store().await;
        std::fs::create_dir_all(t.env.path("/etc/patronus")).unwrap();
        assert_eq!(backend(&t.env), Some(Backend::Busybox));
        let a = SyslogApplier::new(t.env.clone());
        // nothing configured: no file, no restart
        a.apply(&s).await.unwrap();
        assert!(!t.env.has_binary(BB_CONF));
        assert!(t.services.log.lock().unwrap().is_empty());
        let id = add(
            &s,
            json!({"host": "192.0.2.9", "port": 5140, "severity": "warning"}),
        )
        .await
        .unwrap();
        add(&s, json!({"host": "2001:db8::7", "severity": "debug"}))
            .await
            .unwrap();
        let rep = a.apply(&s).await.unwrap();
        let c = read(&t, BB_CONF);
        assert!(lan::is_managed(&t.env, BB_CONF));
        assert!(c.contains("\n192.0.2.9:5140\n"), "{c}");
        assert!(c.contains("\n[2001:db8::7]:514\n"), "{c}");
        assert!(!c.contains("omfwd"));
        assert!(t.services.is_running(BB_SERVICE));
        assert!(
            !t.services.is_running(SERVICE),
            "rsyslog is not the backend"
        );
        // the severity filter busybox cannot honour is reported, not hidden
        assert_eq!(rep.warnings.len(), 1, "{:?}", rep.warnings);
        assert!(rep.warnings[0].contains("every severity"));
        let before = t.services.log.lock().unwrap().len();
        a.apply(&s).await.unwrap();
        assert_eq!(
            t.services.log.lock().unwrap().len(),
            before,
            "unchanged apply must not restart"
        );
        // TCP cannot be honoured by busybox: refused, the file keeps the UDP list
        let tcp = add(&s, json!({"host": "198.51.100.4", "proto": "tcp"}))
            .await
            .unwrap();
        let e = a.apply(&s).await.unwrap_err();
        assert!(
            e.to_string().contains("UDP only") && e.to_string().contains("Invalid request"),
            "{e}"
        );
        assert!(!read(&t, BB_CONF).contains("198.51.100.4"));
        svc::delete_row(&s, &SPEC.colls[0], tcp).await.unwrap();
        // removing every collector empties the list and restarts the logger
        svc::delete_row(&s, &SPEC.colls[0], id).await.unwrap();
        a.apply(&s).await.unwrap();
        let c = read(&t, BB_CONF);
        assert!(!c.contains("192.0.2.9") && c.contains("[2001:db8::7]:514"));
        assert!(t.services.log.lock().unwrap().len() > before);
        let st = a.status(&s).await.unwrap();
        assert_eq!(st["backend"], "busybox");
        assert_eq!(st["installed"], true);
        assert_eq!(st["running"], true);
    }

    #[test]
    fn rsyslog_wins_over_busybox_when_both_exist() {
        let t = testutil::env(&[BIN, BB_LAUNCHER]);
        assert_eq!(backend(&t.env), Some(Backend::Rsyslog));
        let t = testutil::env(&[]);
        assert_eq!(backend(&t.env), None);
        let r = render_busybox(&[]);
        assert!(r.contains(lan::MARKER) && r.contains("no remote collectors"));
    }

    #[tokio::test]
    async fn refuses_when_rsyslog_does_not_read_the_drop_in_directory() {
        let t = testutil::env(&[BIN]);
        let s = testutil::store().await;
        std::fs::create_dir_all(t.env.path("/etc")).unwrap();
        std::fs::write(t.env.path("/etc/rsyslog.conf"), "*.* /var/log/all\n").unwrap();
        add(&s, json!({"host": "192.0.2.9"})).await.unwrap();
        let e = SyslogApplier::new(t.env.clone())
            .apply(&s)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("rsyslog.d"), "{e}");
        let t2 = testutil::env(&[]);
        let e = SyslogApplier::new(t2.env.clone())
            .apply(&s)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("not installed"), "{e}");
    }
    #[test]
    fn priority_templates_carry_facility_and_severity() {
        let r = render_prio_rsyslog("/var/log/patronus/system.log");
        assert!(r.contains("%syslogfacility-text%.%syslogseverity-text%"));
        assert!(r.contains("file=\"/var/log/patronus/system.log\""));
        let n = render_prio_syslogng("/var/log/patronus/system.log", "s_sys");
        assert!(n.contains("${FACILITY}.${LEVEL}"));
        assert!(n.contains("source(s_sys)"));
        assert!(render_prio_sysklogd("/x").contains("RFC5424"));
        assert!(render_prio_logrotate("/x", 0).contains("rotate 1"));
        assert_eq!(
            syslogng_source("@version: 4\n# c\nsource s_sys { system(); internal(); };\n")
                .as_deref(),
            Some("s_sys")
        );
        assert_eq!(syslogng_source("destination d { };"), None);
    }

    #[tokio::test]
    async fn rsyslog_gets_the_priority_drop_in_once_and_busybox_none() {
        let t = testutil::env(&[BIN]);
        let s = testutil::store().await;
        std::fs::create_dir_all(t.env.path("/etc/rsyslog.d")).unwrap();
        std::fs::create_dir_all(t.env.path("/etc/logrotate.d")).unwrap();
        std::fs::write(
            t.env.path("/etc/rsyslog.conf"),
            "$IncludeConfig /etc/rsyslog.d/*.conf\n",
        )
        .unwrap();
        let a = SyslogApplier::new(t.env.clone());
        a.apply(&s).await.unwrap();
        let c = read(&t, PRIO_RSYSLOG_CONF);
        assert!(c.contains("omfile") && c.contains("/var/log/patronus/system.log"));
        assert!(read(&t, PRIO_LOGROTATE_CONF).contains("copytruncate"));
        let n = t.services.log.lock().unwrap().len();
        a.apply(&s).await.unwrap();
        assert_eq!(
            t.services.log.lock().unwrap().len(),
            n,
            "unchanged apply must not restart"
        );
        // managed off: nothing new is written
        s.save_system_config(patronus_config::logview::K_MANAGE_LOGGER, "false")
            .await
            .unwrap();
        s.save_system_config(
            patronus_config::logview::K_MANAGED_FILE,
            "/var/log/other.log",
        )
        .await
        .unwrap();
        a.apply(&s).await.unwrap();
        assert!(!read(&t, PRIO_RSYSLOG_CONF).contains("other.log"));

        let b = testutil::env(&[BB_LAUNCHER]);
        let s2 = testutil::store().await;
        SyslogApplier::new(b.env.clone()).apply(&s2).await.unwrap();
        assert!(
            !b.env.path(PRIO_RSYSLOG_CONF).exists(),
            "busybox syslogd already writes facility.level"
        );
        assert_eq!(logger_kind(&b.env), Some(Logger::Busybox));
    }
}
