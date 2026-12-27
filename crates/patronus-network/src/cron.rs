//! Cron jobs: scheduled commands managed from the web UI, the API
//! (`/api/svc/cron`) and the CLI (`patronus cron`), like pfSense's Cron
//! package and OPNsense's Settings: Cron.
//!
//! The jobs live in the config store (`cron_jobs`, so they are part of config
//! generations, backups and GitOps). The applier renders every ENABLED job
//! into ONE managed file, `/etc/cron.d/patronus-jobs` (cronie reads
//! /etc/cron.d on both OpenRC and systemd images; the file is replaced
//! atomically and cronie notices the new directory entry by itself), and
//! removes that file when no job is enabled. A hand-written file of the same
//! name (no Patronus marker) is never overwritten.
//!
//! Safety rules:
//! * the five schedule fields are parsed strictly (numbers, ranges, lists,
//!   steps, month/day names, which are stored as numbers); anything else is
//!   refused with the field named;
//! * the command is one line: no newline, carriage return, NUL or other
//!   control character (a newline would start a second crontab entry).
//!   `%` is escaped for cron, so it reaches the command literally;
//! * the user is `root` or `nobody`, nothing else. `nobody` (the default) is
//!   the unprivileged account every image already has: a job that only needs
//!   to fetch, ping or write to a world-writable place does not need root.
//!   `root` is a deliberate choice for maintenance that needs it. Changing
//!   jobs needs an admin session either way (same trust as a root shell).
//! * output is discarded (`MAILTO=""`): the images have no MTA.

use crate::lan::{self, invalid, LanEnv, ManagedFile};
use crate::svc::{self, Coll, Field, Kind, Spec, Svc};
use async_trait::async_trait;
use patronus_config::applier::{Applier, ApplyReport, Phase};
use patronus_config::store::ConfigStore;
use patronus_core::{Error, Result};
use serde_json::{json, Value};

/// The one file Patronus owns in /etc/cron.d (no dot: cron ignores names with one).
pub const FILE: &str = "/etc/cron.d/patronus-jobs";
/// cronie's daemon binary (also the name of its OpenRC service / systemd unit).
pub const CROND: &str = "/usr/sbin/crond";
pub const SERVICE: &str = "cronie";
/// Users a job may run as.
pub const USERS: &[&str] = &["nobody", "root"];
pub const MAX_JOBS: usize = 200;
pub const MAX_COMMAND: usize = 1000;

/// Which of the five schedule fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CronPart {
    Minute,
    Hour,
    Dom,
    Month,
    Dow,
}

impl CronPart {
    fn range(self) -> (u32, u32) {
        match self {
            CronPart::Minute => (0, 59),
            CronPart::Hour => (0, 23),
            CronPart::Dom => (1, 31),
            CronPart::Month => (1, 12),
            CronPart::Dow => (0, 7),
        }
    }

    fn what(self) -> &'static str {
        match self {
            CronPart::Minute => "minute 0-59",
            CronPart::Hour => "hour 0-23",
            CronPart::Dom => "day of month 1-31",
            CronPart::Month => "month 1-12 or jan-dec",
            CronPart::Dow => "day of week 0-7 (0 and 7 are Sunday) or sun-sat",
        }
    }

    fn name(self, s: &str) -> Option<u32> {
        const MONTHS: [&str; 12] = [
            "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
        ];
        const DAYS: [&str; 7] = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];
        let s = s.to_ascii_lowercase();
        match self {
            CronPart::Month => MONTHS.iter().position(|m| *m == s).map(|i| i as u32 + 1),
            CronPart::Dow => DAYS.iter().position(|m| *m == s).map(|i| i as u32),
            _ => None,
        }
    }

    fn value(self, s: &str) -> std::result::Result<u32, String> {
        let (lo, hi) = self.range();
        let n = if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && s.len() <= 3 {
            s.parse::<u32>().unwrap_or(u32::MAX)
        } else if let Some(n) = self.name(s) {
            n
        } else {
            return Err(format!("{s:?} is not a valid value ({})", self.what()));
        };
        if (lo..=hi).contains(&n) {
            Ok(n)
        } else {
            Err(format!("{n} is out of range ({})", self.what()))
        }
    }
}

/// Validate one schedule field and return it normalised (names become
/// numbers, so the file only ever carries digits, `*`, `-`, `,` and `/`).
pub fn check_part(part: CronPart, text: &str) -> std::result::Result<String, String> {
    let t = text.trim();
    if t.is_empty() {
        return Err("empty (use * for every)".into());
    }
    let mut items: Vec<String> = Vec::new();
    for item in t.split(',') {
        let (base, step) = match item.split_once('/') {
            Some((b, s)) => (b, Some(s)),
            None => (item, None),
        };
        let mut out = if base == "*" {
            "*".to_string()
        } else if let Some((a, b)) = base.split_once('-') {
            let (a, b) = (part.value(a)?, part.value(b)?);
            if a > b {
                return Err(format!("range {item:?} runs backwards"));
            }
            format!("{a}-{b}")
        } else {
            if step.is_some() {
                return Err(format!(
                    "{item:?}: a step needs * or a range (for example */5 or 10-40/5)"
                ));
            }
            part.value(base)?.to_string()
        };
        if let Some(s) = step {
            let (lo, hi) = part.range();
            match s.parse::<u32>() {
                Ok(n)
                    if (1..=hi - lo + 1).contains(&n) && s.bytes().all(|b| b.is_ascii_digit()) =>
                {
                    out.push_str(&format!("/{n}"))
                }
                _ => {
                    return Err(format!(
                        "step {s:?} is not a number from 1 to {}",
                        hi - lo + 1
                    ))
                }
            }
        }
        items.push(out);
    }
    Ok(items.join(","))
}

/// Validate a command: one line, printable, not empty.
pub fn check_command(text: &str) -> std::result::Result<String, String> {
    let t = text.trim();
    if t.is_empty() {
        return Err("empty".into());
    }
    if t.chars().count() > MAX_COMMAND {
        return Err(format!("longer than {MAX_COMMAND} characters"));
    }
    if let Some(c) = t.chars().find(|c| c.is_control() && *c != '\t') {
        return Err(format!(
            "must be one line without control characters (found {})",
            if c == '\n' {
                "a newline".to_string()
            } else if c == '\r' {
                "a carriage return".to_string()
            } else if c == '\0' {
                "a NUL".to_string()
            } else {
                format!("U+{:04X}", c as u32)
            }
        ));
    }
    Ok(t.to_string())
}

static FIELDS: [Field; 10] = [
    Field::new("name", "Name", Kind::Token)
        .req()
        .help("a short unique label, shown in the list and as a comment in the cron file"),
    Field::new("minute", "Minute", Kind::Cron(CronPart::Minute))
        .def("0")
        .help("0-59, * for every minute, */5 for every 5 minutes, 0,30 or 10-20"),
    Field::new("hour", "Hour", Kind::Cron(CronPart::Hour))
        .def("*")
        .help("0-23 (router time zone), * for every hour"),
    Field::new("dom", "Day of month", Kind::Cron(CronPart::Dom))
        .def("*")
        .help("1-31 or *"),
    Field::new("month", "Month", Kind::Cron(CronPart::Month))
        .def("*")
        .help("1-12, jan-dec or *"),
    Field::new("dow", "Day of week", Kind::Cron(CronPart::Dow))
        .def("*")
        .help("0-7 (0 and 7 are Sunday), sun-sat or *. With both a day of month and a day of week set, a job runs when EITHER matches"),
    Field::new("user", "Run as", Kind::Select(USERS))
        .def("nobody")
        .help("nobody is an unprivileged account (the safe default); root only when the command needs it"),
    Field::new("command", "Command", Kind::Command)
        .req()
        .help("one line, run by /bin/sh. Output is discarded: redirect it to a file or use logger if you want to keep it"),
    Field::new("enabled", "Enabled", Kind::Bool).def("1"),
    Field::new("description", "Description", Kind::Text),
];

static SPEC: Spec = Spec {
    slug: "cron",
    title: "Cron jobs",
    blurb: "Run a command on a schedule: add a job with the usual five cron fields (minute, \
            hour, day of month, month, day of week), the account to run it as and the \
            command. Enabled jobs are written to one managed file in /etc/cron.d and picked \
            up by cron within a minute; disabling or deleting a job removes it again.",
    applier: "cron",
    fields: &[],
    colls: &[Coll {
        key: "jobs",
        title: "Jobs",
        table: "cron_jobs",
        fields: &FIELDS,
        unique: Some("name"),
    }],
    actions: &[],
};

pub fn spec() -> &'static Spec {
    &SPEC
}

pub struct CronSvc;

#[async_trait]
impl Svc for CronSvc {
    fn spec(&self) -> &'static Spec {
        &SPEC
    }

    async fn save_row(
        &self,
        store: &ConfigStore,
        coll: &str,
        id: Option<i64>,
        body: &Value,
    ) -> Result<i64> {
        let c = svc::find_coll(&SPEC, coll)?;
        if id.is_none() && svc::raw_rows(store, c).await?.len() >= MAX_JOBS {
            return Err(invalid(format!("request: at most {MAX_JOBS} cron jobs")));
        }
        svc::save_row(store, c, id, body).await
    }
}

/// One stored job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    pub name: String,
    pub schedule: String,
    pub user: String,
    pub command: String,
    pub enabled: bool,
    pub description: String,
}

pub async fn jobs(store: &ConfigStore) -> Result<Vec<Job>> {
    Ok(svc::raw_rows(store, &SPEC.colls[0])
        .await?
        .iter()
        .map(|r| {
            let g = |k: &str| r[k].as_str().unwrap_or("").to_string();
            Job {
                name: g("name"),
                schedule: ["minute", "hour", "dom", "month", "dow"]
                    .iter()
                    .map(|k| g(k))
                    .collect::<Vec<_>>()
                    .join(" "),
                user: g("user"),
                command: g("command"),
                enabled: lan::flag(&g("enabled")),
                description: g("description"),
            }
        })
        .collect())
}

/// The content of /etc/cron.d/patronus-jobs for the enabled `jobs`.
pub fn render(jobs: &[Job]) -> String {
    let mut c = lan::header("#", "cron jobs");
    c.push_str("SHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\nMAILTO=\"\"\n");
    for j in jobs.iter().filter(|j| j.enabled) {
        c.push('\n');
        c.push_str(&format!("# {}", j.name));
        if !j.description.is_empty() {
            c.push_str(&format!(": {}", j.description));
        }
        c.push('\n');
        // `%` is a newline in a crontab command unless escaped
        c.push_str(&format!(
            "{} {} {}\n",
            j.schedule,
            j.user,
            j.command.replace('%', "\\%")
        ));
    }
    c
}

#[derive(Clone)]
pub struct CronApplier {
    env: LanEnv,
}

impl Default for CronApplier {
    fn default() -> Self {
        Self::new(LanEnv::system())
    }
}

impl CronApplier {
    pub fn new(env: LanEnv) -> Self {
        Self { env }
    }

    fn user_exists(&self, user: &str) -> bool {
        std::fs::read_to_string(self.env.path("/etc/passwd"))
            .map(|s| s.lines().any(|l| l.split(':').next() == Some(user)))
            .unwrap_or(false)
    }
}

#[async_trait]
impl Applier for CronApplier {
    fn name(&self) -> &'static str {
        "cron"
    }

    fn phase(&self) -> Phase {
        Phase::Services
    }

    async fn apply(&self, store: &ConfigStore) -> Result<ApplyReport> {
        let mut rep = ApplyReport::default();
        let all = jobs(store).await?;
        let on: Vec<Job> = all.iter().filter(|j| j.enabled).cloned().collect();
        let path = self.env.path(FILE);
        if on.is_empty() {
            if path.exists() {
                if lan::is_managed(&self.env, FILE) {
                    std::fs::remove_file(&path)
                        .map_err(|e| Error::Config(format!("remove {FILE}: {e}")))?;
                    rep.applied(format!("removed {FILE} (no enabled cron job)"));
                } else {
                    rep.warn(format!(
                        "{FILE} was not written by Patronus: left alone (no cron jobs are configured)"
                    ));
                }
            } else {
                rep.applied("no cron jobs configured");
            }
            return Ok(rep);
        }
        if path.exists() && !lan::is_managed(&self.env, FILE) {
            return Err(Error::Config(format!(
                "{FILE} exists and was not written by Patronus: move it away or rename it before adding cron jobs here"
            )));
        }
        if !self.env.has_binary(CROND) {
            return Err(Error::Service(
                "cron jobs need cronie, which is not installed (emerge sys-process/cronie)".into(),
            )
            .tag_missing("cronie"));
        }
        for j in &on {
            if !self.user_exists(&j.user) {
                return Err(invalid(format!(
                    "cron job {:?}: the account {:?} does not exist on this system",
                    j.name, j.user
                )));
            }
        }
        let changed = lan::install(
            &self.env,
            &ManagedFile {
                path: FILE,
                content: render(&on),
                mode: 0o644,
                group: None,
                check: None,
            },
        )?;
        if changed {
            rep.applied(format!("wrote {FILE} ({} job(s))", on.len()));
        }
        // cronie watches /etc/cron.d itself; only make sure it runs now and at boot
        if let Err(e) = self.env.services.enable(SERVICE) {
            rep.warn(format!("could not enable {SERVICE} at boot: {e}"));
        }
        if !self.env.services.is_running(SERVICE) {
            self.env.services.restart(SERVICE)?;
            rep.applied(format!("{SERVICE} started"));
        }
        rep.applied(format!("{} cron job(s) active", on.len()));
        Ok(rep)
    }

    async fn render(&self, store: &ConfigStore) -> Result<String> {
        let on: Vec<Job> = jobs(store)
            .await?
            .into_iter()
            .filter(|j| j.enabled)
            .collect();
        if on.is_empty() {
            return Ok("# no cron jobs enabled: no file\n".into());
        }
        Ok(format!("## {FILE}\n{}", render(&on)))
    }

    async fn status(&self, store: &ConfigStore) -> Result<Value> {
        let all = jobs(store).await?;
        Ok(json!({
            "jobs": all.len(),
            "enabled_jobs": all.iter().filter(|j| j.enabled).count(),
            "installed": self.env.has_binary(CROND),
            "running": self.env.services.is_running(SERVICE),
            "file_present": self.env.path(FILE).exists(),
            "managed_file": lan::is_managed(&self.env, FILE),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lan::testutil;

    #[test]
    fn schedule_fields_are_parsed_strictly() {
        use CronPart::*;
        assert_eq!(check_part(Minute, "*/5").unwrap(), "*/5");
        assert_eq!(
            check_part(Minute, " 0,15,30-40/5 ").unwrap(),
            "0,15,30-40/5"
        );
        assert_eq!(check_part(Hour, "23").unwrap(), "23");
        assert_eq!(check_part(Month, "Jan,mar-JUN").unwrap(), "1,3-6");
        assert_eq!(check_part(Dow, "mon-fri").unwrap(), "1-5");
        assert_eq!(check_part(Dow, "7").unwrap(), "7");
        assert_eq!(check_part(Dom, "31").unwrap(), "31");
        for (p, bad) in [
            (Minute, "60"),
            (Minute, ""),
            (Minute, "*/0"),
            (Minute, "*/61"),
            (Minute, "5/2"),
            (Minute, "1,,2"),
            (Minute, "a"),
            (Minute, "5-1"),
            (Minute, "1 2"),
            (Minute, "-1"),
            (Minute, "*;reboot"),
            (Minute, "jan"),
            (Hour, "24"),
            (Dom, "0"),
            (Dom, "32"),
            (Month, "13"),
            (Month, "mon"),
            (Dow, "8"),
            (Dow, "funday"),
            (Dow, "1\n2"),
        ] {
            assert!(check_part(p, bad).is_err(), "accepted {p:?} {bad:?}");
        }
        let e = check_part(Minute, "61").unwrap_err();
        assert!(e.contains("out of range") && e.contains("0-59"), "{e}");
    }

    #[test]
    fn commands_must_be_one_clean_line() {
        assert_eq!(check_command("  touch /tmp/x  ").unwrap(), "touch /tmp/x");
        assert!(check_command("a\tb").is_ok());
        for bad in ["", "   ", "a\nb", "a\r\nb", "a\0b", "a\x1bb", "a\x7fb"] {
            assert!(check_command(bad).is_err(), "accepted {bad:?}");
        }
        assert!(check_command(&"x".repeat(MAX_COMMAND + 1)).is_err());
        assert!(check_command("a\nb").unwrap_err().contains("newline"));
    }

    fn job(name: &str, cmd: &str, enabled: bool) -> serde_json::Value {
        json!({"name": name, "minute": "*", "command": cmd, "enabled": enabled, "user": "root"})
    }

    #[test]
    fn render_escapes_percent_and_skips_disabled() {
        let j = |n: &str, c: &str, en| Job {
            name: n.into(),
            schedule: "*/1 * * * *".into(),
            user: "nobody".into(),
            command: c.into(),
            enabled: en,
            description: "d".into(),
        };
        let r = render(&[j("a", "date +%F > /tmp/x", true), j("b", "off", false)]);
        assert!(r.lines().take(3).any(|l| l.contains(lan::MARKER)));
        assert!(r.contains("MAILTO=\"\"\n"));
        assert!(
            r.contains("\n# a: d\n*/1 * * * * nobody date +\\%F > /tmp/x\n"),
            "{r}"
        );
        assert!(!r.contains("off"));
    }

    #[tokio::test]
    async fn rows_are_validated_stored_written_and_removed() {
        let t = testutil::env(&[CROND]);
        std::fs::create_dir_all(t.env.path("/etc/cron.d")).unwrap();
        std::fs::write(
            t.env.path("/etc/passwd"),
            "root:x:0:0::/root:/bin/sh\nnobody:x:65534:65534::/:/sbin/nologin\n",
        )
        .unwrap();
        let s = testutil::store().await;
        let a = CronApplier::new(t.env.clone());
        let c = &SPEC.colls[0];
        // nothing configured: nothing written
        a.apply(&s).await.unwrap();
        assert!(!t.env.path(FILE).exists());
        // refused with a readable message
        for bad in [
            json!({"name": "x", "minute": "61", "command": "true"}),
            json!({"name": "x", "command": "true\nroot rm -rf /"}),
            json!({"name": "x", "command": "true", "user": "ron"}),
            json!({"name": "x", "command": ""}),
            json!({"name": "bad name", "command": "true"}),
            json!({"command": "true"}),
        ] {
            assert!(
                CronSvc.save_row(&s, "jobs", None, &bad).await.is_err(),
                "accepted {bad}"
            );
        }
        let e = CronSvc
            .save_row(
                &s,
                "jobs",
                None,
                &job("x", "true", true)
                    .as_object()
                    .map(|o| {
                        let mut o = o.clone();
                        o.insert("minute".into(), json!("*/70"));
                        Value::Object(o)
                    })
                    .unwrap(),
            )
            .await
            .unwrap_err();
        assert!(e.to_string().to_lowercase().contains("minute"), "{e}");
        let id = CronSvc
            .save_row(&s, "jobs", None, &job("touch", "touch /tmp/p%x", true))
            .await
            .unwrap();
        assert!(
            CronSvc
                .save_row(&s, "jobs", None, &job("touch", "true", true))
                .await
                .is_err(),
            "duplicate name"
        );
        a.apply(&s).await.unwrap();
        let f = testutil::read(&t, FILE);
        assert!(f.contains("\n* * * * * root touch"), "defaults: {f}");
        assert!(f.contains("root touch /tmp/p\\%x\n"), "{f}");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(t.env.path(FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
        // no stray temp file next to it
        let names: Vec<_> = std::fs::read_dir(t.env.path("/etc/cron.d"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 1, "{names:?}");
        // disabled: file goes away
        CronSvc
            .save_row(&s, "jobs", Some(id), &json!({"enabled": false}))
            .await
            .unwrap();
        a.apply(&s).await.unwrap();
        assert!(!t.env.path(FILE).exists());
        // enabled again, then deleted
        CronSvc
            .save_row(&s, "jobs", Some(id), &json!({"enabled": true}))
            .await
            .unwrap();
        a.apply(&s).await.unwrap();
        assert!(t.env.path(FILE).exists());
        CronSvc.delete_row(&s, "jobs", id).await.unwrap();
        a.apply(&s).await.unwrap();
        assert!(!t.env.path(FILE).exists());
        let _ = c;
    }

    #[tokio::test]
    async fn foreign_file_and_missing_pieces_are_reported() {
        let t = testutil::env(&[]);
        std::fs::create_dir_all(t.env.path("/etc/cron.d")).unwrap();
        std::fs::write(t.env.path("/etc/passwd"), "root:x:0:0::/root:/bin/sh\n").unwrap();
        let s = testutil::store().await;
        let a = CronApplier::new(t.env.clone());
        // a hand-written file is not removed when there are no jobs
        std::fs::write(t.env.path(FILE), "* * * * * root true\n").unwrap();
        a.apply(&s).await.unwrap();
        assert!(t.env.path(FILE).exists());
        CronSvc
            .save_row(&s, "jobs", None, &job("a", "true", true))
            .await
            .unwrap();
        let e = a.apply(&s).await.unwrap_err();
        assert!(e.to_string().contains("not written by Patronus"), "{e}");
        std::fs::remove_file(t.env.path(FILE)).unwrap();
        let e = a.apply(&s).await.unwrap_err();
        assert!(e.to_string().contains("cronie"), "{e}");
    }

    #[tokio::test]
    async fn unknown_account_is_refused_at_apply() {
        let t = testutil::env(&[CROND]);
        std::fs::create_dir_all(t.env.path("/etc/cron.d")).unwrap();
        std::fs::write(t.env.path("/etc/passwd"), "root:x:0:0::/root:/bin/sh\n").unwrap();
        let s = testutil::store().await;
        CronSvc
            .save_row(
                &s,
                "jobs",
                None,
                &json!({"name": "n", "command": "true", "user": "nobody"}),
            )
            .await
            .unwrap();
        let e = CronApplier::new(t.env.clone()).apply(&s).await.unwrap_err();
        assert!(e.to_string().contains("nobody"), "{e}");
        assert!(!t.env.path(FILE).exists());
    }
}
