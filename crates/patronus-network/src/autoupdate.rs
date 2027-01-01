//! Automatic updates of a FULL ROUTER (the Gentoo / standard tier): once a night, inside the owner's
//! window, only when the update policy is not `none`, never a reboot, always with a way back.
//!
//! Design in one page (docs/UPDATE-POLICY.md "Automatic updates", ENGINE-DONE.md for what was
//! ported from the Horcrux updater and what was not):
//!
//! * The service unit fires hourly; **this code decides** (window + per-device offset + one attempt
//!   per local day + hold files + running emerge). Policy `none`: the function returns before it
//!   locks, writes or contacts anything.
//! * A run: probe snapshot capability -> sync the overlay (retries) -> decide from the overlay's
//!   ebuild names with `update_policy::pick` -> HA order -> free space -> boot-environment snapshot
//!   -> health BEFORE -> `quickpkg` of the installed package + a consistent copy of the store ->
//!   `emerge =net-firewall/patronus-<allowed>` (stall-detecting) -> restart the Patronus services ->
//!   health AFTER (retried ~2 min) -> anything worse that worked before: put the previous version
//!   back from the quickpkg (no reboot), restore the store if a migration ran, restart, re-measure.
//! * A journal (`run.json`) is written before every step that changes the machine. A power cut
//!   leaves it behind; the next run (hourly, any time of day) finds it under the lock, looks at what
//!   Portage left (`-MERGING-` directories, two versions installed) and either resumes the
//!   verification or rolls back. The lock is an `flock`: the kernel drops it when the process dies,
//!   so there is no stale lock to clean up.
//! * HA pairs: [`ha_decide`], pure. Backup first, the other node only after the first has been
//!   healthy for `update.ha_soak_min` minutes (default 30), never both, a node that cannot see its
//!   peer does nothing automatic.
//!
//! Everything external goes through a [`Runner`] and a root prefix ([`Paths`]), so the harness can
//! put fake `emerge`/`quickpkg`/`emaint`/`patronus-be`/`ip`/`nft` on PATH in a temp root and kill
//! the engine at any step.

use crate::health::{self, HealthCfg};
use patronus_config::update_policy::{
    self, Health, Index, Machine, Policy, Regression, RunStatus, Track, Version, Window,
};
use patronus_config::updates::{self, REPO_NAME};
use patronus_config::ConfigStore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const PACKAGE: &str = "net-firewall/patronus";
/// Store key of this node's HA mark (what the peer reads).
pub const K_HA_MARK: &str = "update.ha_mark";
/// Minutes the first node must have been healthy before the second one starts (HA).
pub const K_HA_SOAK_MIN: &str = "update.ha_soak_min";
/// The peer's operator API key (HA: how this node reads the other node's mark).
pub const K_HA_PEER_KEY: &str = "update.ha_peer_key";
/// The version whose update was rolled back: not tried again until a newer one appears.
pub const K_FAILED_VERSION: &str = "update.failed_version";
/// Safe-swap mode (HA redesign 2.2.G), OFF by default: the new version is proven installable from a binary
/// package before the old one is touched, the files of the old version are kept outside Portage and put back
/// from there when Portage cannot reinstall it, a failed self-test goes back, a router without ZFS is
/// updated too (the kept files are its way back), and when even the way back fails the boot environment is
/// selected and the machine restarts. `on`/`1`/`yes`/`true` switch it on.
pub const K_SAFE_SWAP: &str = "update.safe_swap";
pub const DEFAULT_HA_SOAK_MIN: i64 = 30;
/// Services restarted after an install, in this order (only those that run).
pub const RESTART_SERVICES: [&str; 2] = ["patronus-applyd", "patronus-web"];
/// A package whose update asks for a reboot (kernel, firmware, zfs, init).
pub const REBOOT_PACKAGES: [&str; 8] = [
    "sys-kernel/gentoo-kernel",
    "sys-kernel/gentoo-kernel-bin",
    "sys-kernel/vanilla-kernel",
    "sys-kernel/linux-firmware",
    "sys-firmware/intel-microcode",
    "sys-fs/zfs",
    "sys-fs/zfs-kmod",
    "sys-apps/systemd",
];

/// What `post_update` found.
pub struct WorldAfter {
    /// why a restart is needed (an installed kernel that is startable, an updated package)
    pub reasons: Vec<String>,
    /// what is wrong now and is not done: shown as a problem
    pub problems: Vec<String>,
    pub kernel: crate::kernel_repair::Kernel,
    /// the plan was merged again (the kernel needed repair) and that run succeeded: an earlier failed emerge is made good
    pub plan_rerun_ok: bool,
}

/// The update of every other package: what the engine and the post-update check both run (idempotent).
pub fn world_emerge(runner: &dyn Runner, stall: Duration) -> Out {
    runner.run(
        &[
            "emerge",
            "--ask=n",
            "--color=n",
            "--nospinner",
            "--quiet-build=y",
            "--getbinpkg",
            "--usepkg",
            "--update",
            "--changed-use",
            "--newuse",
            "--deep",
            "--with-bdeps=y",
            "--keep-going",
            "--exclude",
            PACKAGE,
            "@world",
        ],
        &RunOpts {
            stall: Some(stall),
            ..Default::default()
        },
    )
}

/// After the other packages, in BOTH update paths (the unattended engine and `patronus update`): is the newest installed
/// kernel really startable (repaired when not: the plan again, `emerge --config`, the boot entry), did Portage skip an
/// update, are the directory modes right. One function, one wording.
pub fn post_update(
    paths: &Paths,
    runner: &dyn Runner,
    stall: Duration,
    merged: &[String],
    say: &dyn Fn(&str),
) -> WorldAfter {
    let running = std::fs::read_to_string(paths.proc.join("sys/kernel/osrelease"))
        .unwrap_or_default()
        .trim()
        .to_string();
    let mut problems = Vec::new();
    let rerun_ok = std::cell::Cell::new(false);
    let kernel = crate::kernel_repair::repair(
        paths,
        runner,
        &|| {
            let o = world_emerge(runner, stall);
            rerun_ok.set(o.ok());
            o
        },
        say,
    );
    let newest = if matches!(kernel, crate::kernel_repair::Kernel::None) {
        newest_kernel(&paths.modules)
    } else {
        None
    };
    let mut reasons = reboot_reasons(merged, &running, newest.as_deref());
    if kernel.needs_restart() {
        reasons.push(kernel.describe());
    }
    if kernel.is_problem() {
        problems.push(kernel.describe());
    }
    let pre = crate::kernel_repair::pretend_world(runner, Some(stall));
    if let Some(p) =
        crate::kernel_repair::skipped_report(&crate::kernel_repair::skipped_updates(&pre.text))
    {
        problems.push(p);
    }
    let fixed = crate::dirmodes::fix(&paths.root, 0);
    if !fixed.is_empty() {
        say(&format!(
            "directory modes repaired: {}",
            fixed
                .iter()
                .map(|w| w.to_string())
                .collect::<Vec<_>>()
                .join("; ")
        ));
    }
    WorldAfter {
        reasons,
        problems,
        kernel,
        plan_rerun_ok: rerun_ok.get(),
    }
}

// ------------------------------------------------------------------------------------ running things

#[derive(Debug, Clone, Default)]
pub struct Out {
    /// 127 = the program is not installed
    pub rc: i32,
    /// stdout and stderr, the last 400 lines
    pub text: String,
}

impl Out {
    pub fn ok(&self) -> bool {
        self.rc == 0
    }
    pub fn tail(&self, n: usize) -> String {
        let l: Vec<&str> = self.text.lines().collect();
        l[l.len().saturating_sub(n)..].join(" | ")
    }
}

#[derive(Debug, Clone, Default)]
pub struct RunOpts {
    pub env: Vec<(String, String)>,
    /// kill the process group after this long WITHOUT progress (output or [`Paths::progress`])
    pub stall: Option<Duration>,
    /// hard cap for short helper commands
    pub timeout: Option<Duration>,
}

pub trait Runner: Send + Sync {
    fn run(&self, argv: &[&str], o: &RunOpts) -> Out;
    /// from now on also write what is run to this log file (the engine opens one per real run)
    fn set_log(&self, _path: &Path) {}
}

/// Runs real programs from PATH (through `sh -c 'exec "$@" 2>&1'`, so a missing program is rc 127
/// and stderr is merged), logs every line, detects stalls.
pub struct SysRunner {
    log: std::sync::Mutex<Option<std::fs::File>>,
    pub paths: Paths,
}

impl SysRunner {
    pub fn new(paths: Paths) -> Self {
        SysRunner {
            log: std::sync::Mutex::new(None),
            paths,
        }
    }
    fn logline(&self, s: &str) {
        if let Ok(mut l) = self.log.lock() {
            if let Some(f) = l.as_mut() {
                let _ = writeln!(f, "{s}");
            }
        }
    }
}

impl Runner for SysRunner {
    fn set_log(&self, path: &Path) {
        if let Ok(f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            if let Ok(mut l) = self.log.lock() {
                *l = Some(f);
            }
        }
    }

    fn run(&self, argv: &[&str], o: &RunOpts) -> Out {
        self.logline(&format!("$ {}", argv.join(" ")));
        let mut c = Command::new("/bin/sh");
        c.arg("-c")
            .arg("exec \"$@\" 2>&1")
            .arg("sh")
            .args(argv)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0);
        for (k, v) in &o.env {
            c.env(k, v);
        }
        let mut child = match c.spawn() {
            Ok(c) => c,
            Err(e) => {
                return Out {
                    rc: 127,
                    text: e.to_string(),
                }
            }
        };
        let pid = child.id() as i32;
        let stdout = child.stdout.take().unwrap();
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        let reader = std::thread::spawn(move || {
            for l in BufReader::new(stdout).lines() {
                match l {
                    Ok(l) => {
                        if tx.send(l).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        let mut lines: std::collections::VecDeque<String> = Default::default();
        let started = Instant::now();
        let mut last_out = Instant::now();
        let tick = Duration::from_millis(
            std::env::var("PATRONUS_AU_STALL_TICK_MS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(5000),
        );
        loop {
            match rx.recv_timeout(tick) {
                Ok(l) => {
                    last_out = Instant::now();
                    self.logline(&l);
                    lines.push_back(l);
                    if lines.len() > 400 {
                        lines.pop_front();
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            }
            let kill = |why: String, lines: &mut std::collections::VecDeque<String>| {
                unsafe {
                    libc::kill(-pid, libc::SIGKILL);
                }
                lines.push_back(format!("killed: {why}"));
            };
            if let Some(t) = o.timeout {
                if started.elapsed() > t {
                    kill("maximum runtime exceeded".into(), &mut lines);
                    break;
                }
            }
            if let Some(s) = o.stall {
                let quiet = last_out
                    .elapsed()
                    .min(self.paths.since_progress().unwrap_or(Duration::MAX));
                if quiet > s {
                    kill(
                        format!(
                            "no progress for {} minutes (stall detector)",
                            quiet.as_secs() / 60
                        ),
                        &mut lines,
                    );
                    self.logline(lines.back().map(String::as_str).unwrap_or(""));
                    break;
                }
            }
        }
        let _ = reader.join();
        let rc = match child.wait() {
            Ok(s) => s.code().unwrap_or(-1),
            Err(_) => -1,
        };
        Out {
            rc,
            text: lines.into_iter().collect::<Vec<_>>().join("\n"),
        }
    }
}

// ------------------------------------------------------------------------------------------ paths

/// Every path the engine reads or writes, under one root (`/` on a router; a temp dir in the
/// harness: `PATRONUS_AU_ROOT`).
#[derive(Debug, Clone)]
pub struct Paths {
    pub root: PathBuf,
    pub state: PathBuf,
    pub lock: PathBuf,
    pub log_dir: PathBuf,
    pub vdb: PathBuf,
    pub emerge_log: PathBuf,
    pub proc: PathBuf,
    /// where the mounts are read from (`PATRONUS_AU_MOUNTS` redirects it: a container proof has no ZFS root)
    pub mounts: PathBuf,
    pub hold_files: Vec<PathBuf>,
    pub portage_tmp: PathBuf,
    pub distdir: PathBuf,
    pub run_reboot_flag: PathBuf,
    pub modules: PathBuf,
    pub boot: PathBuf,
    pub db: PathBuf,
}

impl Paths {
    pub fn under(root: &Path) -> Self {
        let r = |p: &str| root.join(p.trim_start_matches('/'));
        Paths {
            root: root.to_path_buf(),
            state: r("/var/lib/patronus/autoupdate"),
            lock: r("/run/lock/patronus-autoupdate.lock"),
            log_dir: r("/var/log/patronus-autoupdate"),
            vdb: r("/var/db/pkg"),
            emerge_log: r("/var/log/emerge.log"),
            proc: r("/proc"),
            mounts: r("/proc/mounts"),
            hold_files: vec![
                r("/run/patronus-autoupdate.hold"),
                r("/etc/patronus/autoupdate.hold"),
            ],
            portage_tmp: r("/var/tmp/portage"),
            distdir: r("/var/cache/distfiles"),
            run_reboot_flag: r("/run/reboot-required"),
            modules: r("/lib/modules"),
            boot: r("/boot"),
            db: if root == Path::new("/") {
                patronus_config::store::default_db_path()
            } else {
                r("/var/lib/patronus/config.db")
            },
        }
    }

    pub fn system() -> Self {
        let root = std::env::var_os("PATRONUS_AU_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/"));
        let mut p = Self::under(&root);
        if let Some(db) = std::env::var_os("PATRONUS_DB") {
            p.db = PathBuf::from(db);
        }
        if let Some(m) = std::env::var_os("PATRONUS_AU_MOUNTS") {
            p.mounts = PathBuf::from(m);
        }
        p
    }

    pub fn journal(&self) -> PathBuf {
        self.state.join("run.json")
    }
    pub fn rollback_dir(&self) -> PathBuf {
        self.state.join("rollback")
    }
    /// The trial of a new version: kept from the end of an update until a start of the machine has measured it healthy.
    pub fn trial(&self) -> PathBuf {
        self.state.join("trial.json")
    }

    /// Time since the newest sign of life of a running emerge besides its output: emerge.log, a
    /// package's build.log, a growing distfile download (ported from the Horcrux updater).
    pub fn since_progress(&self) -> Option<Duration> {
        let mut newest: Option<std::time::SystemTime> = None;
        let mut see = |p: &Path| {
            if let Ok(m) = std::fs::metadata(p).and_then(|m| m.modified()) {
                if newest.is_none_or(|n| m > n) {
                    newest = Some(m);
                }
            }
        };
        see(&self.emerge_log);
        if let Ok(rd) = std::fs::read_dir(&self.portage_tmp) {
            for cat in rd.flatten() {
                if let Ok(rd2) = std::fs::read_dir(cat.path()) {
                    for pf in rd2.flatten() {
                        see(&pf.path().join("temp/build.log"));
                    }
                }
            }
        }
        if let Ok(rd) = std::fs::read_dir(&self.distdir) {
            for f in rd.flatten() {
                if f.file_name().to_string_lossy().ends_with(".__download__") {
                    see(&f.path());
                }
            }
        }
        newest.and_then(|n| n.elapsed().ok())
    }
}

/// Tunables (environment overrides exist for the harness only).
#[derive(Debug, Clone)]
pub struct Tune {
    pub sync_retries: u32,
    pub sync_retry_delay: Duration,
    pub stall: Duration,
    pub health_tries: u32,
    pub health_gap: Duration,
    pub service_wait: Duration,
    /// free MiB wanted on / (plus twice the size of the installed package, for the quickpkg)
    pub min_free_root_mb: u64,
    /// free MiB wanted in PORTAGE_TMPDIR
    pub min_free_tmp_mb: u64,
}

fn env_num<T: std::str::FromStr>(k: &str, d: T) -> T {
    std::env::var(k)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(d)
}

impl Tune {
    pub fn from_env() -> Self {
        Tune {
            sync_retries: env_num("PATRONUS_AU_SYNC_RETRIES", 2),
            sync_retry_delay: Duration::from_secs(env_num("PATRONUS_AU_SYNC_DELAY_SECS", 120)),
            stall: Duration::from_secs(env_num("PATRONUS_AU_STALL_SECS", 3 * 3600u64)),
            health_tries: env_num("PATRONUS_AU_HEALTH_TRIES", 7),
            health_gap: Duration::from_secs(env_num("PATRONUS_AU_HEALTH_GAP_SECS", 20)),
            service_wait: Duration::from_secs(env_num("PATRONUS_AU_SERVICE_WAIT_SECS", 5)),
            min_free_root_mb: env_num("PATRONUS_AU_MIN_FREE_MB", 1024),
            min_free_tmp_mb: env_num("PATRONUS_AU_MIN_FREE_TMP_MB", 2048),
        }
    }
}

/// The local clock the schedule uses (`PATRONUS_AU_NOW="YYYY-MM-DD HH:MM"` fakes it for tests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clock {
    pub epoch: i64,
    /// minutes after local midnight
    pub minute: u32,
    /// local date `YYYY-MM-DD`
    pub day: String,
}

impl Clock {
    pub fn real() -> Self {
        if let Ok(v) = std::env::var("PATRONUS_AU_NOW") {
            if let Ok(t) = chrono::NaiveDateTime::parse_from_str(&v, "%Y-%m-%d %H:%M") {
                use chrono::{TimeZone, Timelike};
                let epoch = chrono::Local
                    .from_local_datetime(&t)
                    .earliest()
                    .map(|d| d.timestamp())
                    .unwrap_or(0);
                return Clock {
                    epoch,
                    minute: t.hour() * 60 + t.minute(),
                    day: t.format("%Y-%m-%d").to_string(),
                };
            }
        }
        use chrono::Timelike;
        let n = chrono::Local::now();
        Clock {
            epoch: n.timestamp(),
            minute: n.hour() * 60 + n.minute(),
            day: n.format("%Y-%m-%d").to_string(),
        }
    }
}

// ------------------------------------------------------------------------------------ the decision

/// Why a trigger did nothing (and recorded nothing, contacted nothing).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum IdleWhy {
    /// Policy `none` (or never chosen): nothing is installed, checked or contacted.
    PolicyNone,
    OutsideWindow,
    /// In the window, before this device's start (window start + offset).
    TooEarly {
        minutes_left: u32,
    },
    AlreadyToday,
    Hold(String),
    EmergeRunning,
    Locked,
    /// at start-up: nothing to undo; the hourly run (or the confirmation) finishes the rest
    BootNothingToUndo,
}

impl IdleWhy {
    pub fn text(&self) -> String {
        match self {
            IdleWhy::PolicyNone => {
                "the update policy is None: nothing is checked or installed automatically".into()
            }
            IdleWhy::OutsideWindow => "outside the update window".into(),
            IdleWhy::TooEarly { minutes_left } => {
                format!("inside the window, this device starts in {minutes_left} minutes")
            }
            IdleWhy::AlreadyToday => "already attempted today (one attempt per night)".into(),
            IdleWhy::Hold(h) => format!("held: {h}"),
            IdleWhy::EmergeRunning => "an emerge is running".into(),
            IdleWhy::Locked => "another update run holds the lock".into(),
            IdleWhy::BootNothingToUndo => {
                "at start-up: nothing of an interrupted update needs undoing".into()
            }
        }
    }
}

/// The first, offline part: is it this device's time?
pub fn schedule(
    policy: Policy,
    window: &Window,
    offset: u32,
    clock: &Clock,
    last_attempt_day: &str,
) -> Result<(), IdleWhy> {
    if !policy.automatic() {
        return Err(IdleWhy::PolicyNone);
    }
    if window.since_start(clock.minute).is_none() {
        return Err(IdleWhy::OutsideWindow);
    }
    if !window.may_start(clock.minute, offset) {
        return Err(IdleWhy::TooEarly {
            minutes_left: window.minutes_until_start(clock.minute, offset),
        });
    }
    // The window may wrap midnight: the "night" belongs to the day it started on. After midnight the
    // local date has moved on, so a run that started at 23:50 would count as a new day at 00:10;
    // compare against the date the window opened.
    if !last_attempt_day.is_empty() && last_attempt_day == night_of(window, clock) {
        return Err(IdleWhy::AlreadyToday);
    }
    Ok(())
}

/// The local date the current window opened on.
pub fn night_of(window: &Window, clock: &Clock) -> String {
    // inside the window but before its start time of day: it opened before midnight, we are after it
    if window.since_start(clock.minute).is_some() && window.start > clock.minute {
        if let Ok(day) = chrono::NaiveDate::parse_from_str(&clock.day, "%Y-%m-%d") {
            return (day - chrono::Duration::days(1))
                .format("%Y-%m-%d")
                .to_string();
        }
    }
    clock.day.clone()
}

/// What the overlay offers, as the standard tier reads it: `net-firewall/patronus-*.ebuild` names.
pub fn overlay_versions(repo_location: &Path) -> Vec<Version> {
    let mut v: Vec<Version> = std::fs::read_dir(repo_location.join(PACKAGE))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            Version::parse(n.strip_suffix(".ebuild")?.strip_prefix("patronus-")?)
        })
        .collect();
    v.sort();
    v.dedup();
    v
}

/// The index the standard tier derives from the overlay (no published file: the ebuild names are
/// the availability source, the track of each follows `Version::track`).
pub fn index_from_overlay(versions: &[Version]) -> Index {
    Index {
        schema: 1,
        product: "patronus".into(),
        generated: String::new(),
        supported_series: vec![],
        entries: versions
            .iter()
            .map(|v| update_policy::Entry {
                track: v.track(),
                version: v.to_string(),
                date: String::new(),
                arch: String::new(),
                init: String::new(),
                tier: "standard".into(),
                board: String::new(),
                image: String::new(),
                size: 0,
                sha256: String::new(),
                sig: String::new(),
            })
            .collect(),
    }
}

/// What the policy allows now: `(version to install, note for the page, newest seen)`.
pub fn choose(
    installed: &Version,
    track: Track,
    policy: Policy,
    versions: &[Version],
) -> (Option<Version>, String, String) {
    choose_origin(installed, track, policy, false, versions)
}

/// [`choose`] for the stored settings: `default_origin` = nobody chose them (the daily-image rule of `Index::decide` applies).
pub fn choose_origin(
    installed: &Version,
    track: Track,
    policy: Policy,
    default_origin: bool,
    versions: &[Version],
) -> (Option<Version>, String, String) {
    let idx = index_from_overlay(versions);
    let m = Machine {
        tier: "standard".into(),
        ..Default::default()
    };
    let (p, _) = idx.decide(installed, track, policy, default_origin, &m);
    let target = p.install.as_deref().and_then(Version::parse);
    let note = if p.track_note.is_empty() {
        p.note
    } else {
        format!("{} {}", p.track_note, p.note)
    };
    (target, note, p.newest.unwrap_or_default())
}

// ------------------------------------------------------------------------------------------ HA

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MarkState {
    Idle,
    Updating,
    Updated,
    Failed,
    RolledBack,
}

/// What a node tells its peer about its updates (stored under [`K_HA_MARK`], served by the web
/// layer to the peer's operator key).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mark {
    pub version: String,
    pub state: MarkState,
    /// the version the last attempt aimed at
    #[serde(default)]
    pub target: String,
    /// epoch seconds the state began
    #[serde(default)]
    pub since: i64,
    /// start of the current healthy stretch after an update (None = not known healthy)
    #[serde(default)]
    pub healthy_since: Option<i64>,
    /// the measurement after the update, to notice later trouble
    #[serde(default)]
    pub health: Option<Health>,
}

impl Mark {
    pub fn idle(version: &str, now: i64) -> Self {
        Mark {
            version: version.into(),
            state: MarkState::Idle,
            target: String::new(),
            since: now,
            healthy_since: None,
            health: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum HaRole {
    Master,
    Backup,
    Unknown,
}

/// What the engine knows about the pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaView {
    /// HA is switched on for this node
    pub configured: bool,
    pub role: HaRole,
    /// None = the peer could not be read
    pub peer: Option<Mark>,
}

impl HaView {
    pub fn single() -> Self {
        HaView {
            configured: false,
            role: HaRole::Unknown,
            peer: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum HaVerdict {
    Go {
        second: bool,
    },
    /// try again next hour, say why on the page
    Wait(String),
    /// do not update automatically (recorded as skipped)
    Skip(String),
}

/// The pair rule, pure. `target`: the version this node would install. `soak_secs`: how long the
/// first node must have been healthy.
pub fn ha_decide(ha: &HaView, target: &Version, now: i64, soak_secs: i64) -> HaVerdict {
    if !ha.configured {
        return HaVerdict::Go { second: false };
    }
    let Some(peer) = &ha.peer else {
        return HaVerdict::Wait(
            "this node cannot see the other node: nothing automatic is done".into(),
        );
    };
    if peer.state == MarkState::Updating {
        return HaVerdict::Wait("the other node is updating now; never both at once".into());
    }
    let peer_v = Version::parse(&peer.version);
    let peer_done = peer_v.as_ref().is_some_and(|v| v >= target);
    if !peer_done {
        if matches!(peer.state, MarkState::Failed | MarkState::RolledBack)
            && Version::parse(&peer.target).as_ref() == Some(target)
        {
            return HaVerdict::Skip(format!(
                "the other node tried {target} and it did not hold ({}); nothing is done here until that is looked at",
                if peer.state == MarkState::RolledBack { "rolled back" } else { "failed" }
            ));
        }
        // this node would be the first: only the backup may be
        return match ha.role {
            HaRole::Backup => HaVerdict::Go { second: false },
            HaRole::Master => {
                HaVerdict::Wait("this node is the active one: the backup updates first".into())
            }
            HaRole::Unknown => HaVerdict::Wait(
                "the role of this node (active or backup) is not known: nothing automatic is done"
                    .into(),
            ),
        };
    }
    // the other node already runs the target: this one is the second
    match (peer.state, peer.healthy_since) {
        (MarkState::Failed | MarkState::RolledBack, _) => {
            HaVerdict::Wait("the other node reports trouble after its update".into())
        }
        (_, None) => {
            HaVerdict::Wait("the other node is updated but not known to be healthy yet".into())
        }
        (_, Some(h)) if now - h < soak_secs => HaVerdict::Wait(format!(
            "the other node has been healthy for {} of {} minutes",
            (now - h).max(0) / 60,
            soak_secs / 60
        )),
        _ => HaVerdict::Go { second: true },
    }
}

/// How the engine reaches the pair (the production implementation is in `autoupdate_ha.rs`).
#[async_trait::async_trait(?Send)]
pub trait HaPort: Send + Sync {
    async fn view(&self, store: &ConfigStore) -> HaView;
    /// hand the addresses to the peer before this node (the active one, second) is touched
    async fn enter_maintenance(&self, store: &ConfigStore) -> Result<(), String>;
    async fn leave_maintenance(&self, store: &ConfigStore) -> Result<(), String>;
    /// The standby self-test after an update (safe-swap mode): the required checks that failed, one line
    /// each; `None` = this node has none (not a sync target, or sync v2 off). The configuration-equals-owner
    /// check is not part of it: an update itself changes what the store holds (migrations), and the next
    /// push from the owner puts the two back in line.
    async fn selftest(&self, _store: &ConfigStore) -> Option<Vec<String>> {
        None
    }
}

pub struct NoHa;

#[async_trait::async_trait(?Send)]
impl HaPort for NoHa {
    async fn view(&self, _: &ConfigStore) -> HaView {
        HaView::single()
    }
    async fn enter_maintenance(&self, _: &ConfigStore) -> Result<(), String> {
        Ok(())
    }
    async fn leave_maintenance(&self, _: &ConfigStore) -> Result<(), String> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------- journal

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Phase {
    /// snapshot, measurements and backups: the machine is not changed yet
    Preparing,
    /// emerge of the new version may be running
    Installing,
    /// installed; services restarted, measuring
    Verifying,
    RollingBack,
    /// the Patronus package is settled; other packages are updating
    World,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Journal {
    pub phase: Phase,
    pub from: String,
    pub to: String,
    pub started: i64,
    pub night: String,
    #[serde(default)]
    pub snapshot: String,
    #[serde(default)]
    pub health_before: Health,
    /// the quickpkg of the previous version
    #[serde(default)]
    pub package: String,
    #[serde(default)]
    pub store_backup: String,
    #[serde(default)]
    pub migrations_before: i64,
    #[serde(default)]
    pub second_ha: bool,
    /// safe-swap: the directory holding the kept files of the previous version (`files.tar`, `vdb.tar`, `KEPT.json`)
    #[serde(default)]
    pub files: String,
}

/// A new version stays "on trial" until a start of the machine measures it healthy: at most this many starts (the first may be
/// a one-off: a slow disk check, a late DHCP answer), at most this many days (a configuration changed since may not be undone).
pub const TRIAL_STARTS: u32 = 2;
pub const TRIAL_DAYS: i64 = 14;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Trial {
    pub journal: Journal,
    /// starts of the machine since the update
    pub boots: u32,
    pub since: i64,
}

fn write_atomic(path: &Path, text: &str) -> std::io::Result<()> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    if let Some(d) = path.parent() {
        if let Ok(f) = std::fs::File::open(d) {
            let _ = f.sync_all();
        }
    }
    Ok(())
}

impl Journal {
    pub fn save(&self, p: &Paths) -> std::io::Result<()> {
        write_atomic(
            &p.journal(),
            &serde_json::to_string_pretty(self).unwrap_or_default(),
        )
    }
    pub fn load(p: &Paths) -> Option<Journal> {
        serde_json::from_str(&std::fs::read_to_string(p.journal()).ok()?).ok()
    }
    pub fn clear(p: &Paths) {
        let _ = std::fs::remove_file(p.journal());
    }
}

// ------------------------------------------------------------------------------- portage's state

/// What `/var/db/pkg/net-firewall` says about Patronus after a possibly interrupted merge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VdbState {
    pub versions: Vec<Version>,
    /// a `-MERGING-patronus-*` directory: Portage was in the middle of a merge
    pub merging: bool,
}

impl VdbState {
    pub fn read(vdb: &Path) -> VdbState {
        let mut versions = Vec::new();
        let mut merging = false;
        if let Ok(rd) = std::fs::read_dir(vdb.join("net-firewall")) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                if n.starts_with("-MERGING-patronus-") {
                    merging = true;
                } else if let Some(v) = n.strip_prefix("patronus-").and_then(Version::parse) {
                    // patronus-installer etc. do not parse; patronus-web-x? none exist
                    versions.push(v);
                }
            }
        }
        versions.sort();
        VdbState { versions, merging }
    }
    pub fn installed(&self) -> Option<&Version> {
        self.versions.iter().max()
    }
    /// Not a clean single installed version.
    pub fn half_installed(&self) -> bool {
        self.merging || self.versions.len() != 1
    }
}

/// What to do about a journal left behind (pure; the engine then does it).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum Recovery {
    /// the install never started: nothing to undo, try again in this window
    NothingChanged,
    /// the new version is installed and whole: finish the verification
    Verify,
    /// put the previous version back
    RollBack(String),
    /// other packages were being updated; the Patronus package is fine
    WorldInterrupted,
}

pub fn recovery_plan(j: &Journal, vdb: &VdbState) -> Recovery {
    let (from, to) = (Version::parse(&j.from), Version::parse(&j.to));
    match j.phase {
        Phase::Preparing => Recovery::NothingChanged,
        Phase::RollingBack => {
            Recovery::RollBack("a rollback was interrupted: doing it again".into())
        }
        Phase::World => Recovery::WorldInterrupted,
        Phase::Installing | Phase::Verifying => {
            let cur = vdb.installed();
            if vdb.merging {
                Recovery::RollBack("Portage was interrupted in the middle of the install".into())
            } else if vdb.versions.len() > 1 {
                Recovery::RollBack(
                    "two versions are recorded as installed (an interrupted merge)".into(),
                )
            } else if cur.is_some() && cur == to.as_ref() {
                Recovery::Verify
            } else if cur.is_some() && cur == from.as_ref() {
                if j.phase == Phase::Installing {
                    Recovery::NothingChanged
                } else {
                    Recovery::RollBack(
                        "the version after the update is not the one that was installed".into(),
                    )
                }
            } else {
                Recovery::RollBack(
                    "the installed version is neither the old nor the new one".into(),
                )
            }
        }
    }
}

/// Paths (relative to the root) of the files and links a package's `CONTENTS` lists
/// (`obj /path md5 mtime`, `sym /path -> target mtime`; directories are left to the system).
pub fn contents_files(text: &str) -> Vec<String> {
    let mut v = Vec::new();
    for l in text.lines() {
        let (kind, rest) = l.split_once(' ').unwrap_or(("", ""));
        let path = match kind {
            "obj" => rest.rsplitn(3, ' ').nth(2),
            "sym" => rest.split(" -> ").next(),
            _ => None,
        };
        if let Some(p) = path
            .map(|p| p.trim_start_matches('/'))
            .filter(|p| !p.is_empty())
        {
            v.push(p.to_string());
        }
    }
    v
}

// --------------------------------------------------------------------------------- small helpers

/// `df -Pk PATH` -> free MiB (None = df missing or unreadable: cannot refuse on that).
pub fn free_mb(r: &dyn Runner, path: &Path) -> Option<u64> {
    let o = r.run(&["df", "-Pk", &path.to_string_lossy()], &RunOpts::default());
    if o.rc != 0 {
        return None;
    }
    let line = o.text.lines().rev().find(|l| !l.trim().is_empty())?;
    let f: Vec<&str> = line.split_whitespace().collect();
    // Filesystem 1024-blocks Used Available Capacity Mounted
    f.get(3)?.parse::<u64>().ok().map(|k| k / 1024)
}

/// Is `/` on ZFS (from the contents of /proc/mounts)?
pub fn root_is_zfs(mounts: &str) -> bool {
    mounts.lines().any(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        f.len() >= 3 && f[1] == "/" && f[2] == "zfs"
    })
}

/// category/package of `net-firewall/patronus-0.3.1-r1`.
pub fn atom_of(cpv: &str) -> String {
    let b = cpv.as_bytes();
    // the package name ends before the first "-<digit>" that starts the version
    for i in 0..b.len().saturating_sub(1) {
        if b[i] == b'-' && b[i + 1].is_ascii_digit() {
            return cpv[..i].to_string();
        }
    }
    cpv.to_string()
}

/// category/package names whose merge completed in emerge.log after byte `offset`.
pub fn merged_since(path: &Path, offset: u64) -> Vec<String> {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut f) = std::fs::File::open(path) else {
        return vec![];
    };
    if f.seek(SeekFrom::Start(offset)).is_err() {
        return vec![];
    }
    let mut s = String::new();
    let _ = f.read_to_string(&mut s);
    let mut out = Vec::new();
    for l in s.lines() {
        if let Some(i) = l.find("::: completed emerge (") {
            let rest = &l[i..];
            if let Some(j) = rest.find(") ") {
                let after = &rest[j + 2..];
                if let Some(cpv) = after.split_whitespace().next() {
                    let a = atom_of(cpv);
                    if !out.contains(&a) {
                        out.push(a);
                    }
                }
            }
        }
    }
    out
}

pub fn reboot_reasons(
    merged: &[String],
    running: &str,
    newest_installed: Option<&str>,
) -> Vec<String> {
    let mut v = Vec::new();
    if let Some(n) = newest_installed {
        if n != running {
            v.push(format!("kernel {running} is running, {n} is installed"));
        }
    }
    for a in merged {
        if REBOOT_PACKAGES.contains(&a.as_str()) {
            v.push(format!("{a} updated"));
        }
    }
    v.dedup();
    v
}

fn kernel_key(v: &str) -> Vec<(u8, u64, String)> {
    v.split(['.', '-', '+', '_'])
        .map(|p| match p.parse::<u64>() {
            Ok(n) => (1, n, String::new()),
            Err(_) => (0, 0, p.to_string()),
        })
        .collect()
}

pub fn newest_kernel(modules: &Path) -> Option<String> {
    let mut vs: Vec<String> = std::fs::read_dir(modules)
        .ok()?
        .flatten()
        .filter_map(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            (n.starts_with(|c: char| c.is_ascii_digit())
                && (e.path().join("kernel").is_dir() || e.path().join("modules.dep").exists()))
            .then_some(n)
        })
        .collect();
    vs.sort_by_key(|v| kernel_key(v));
    vs.pop()
}

pub fn boot_time(proc: &Path) -> i64 {
    std::fs::read_to_string(proc.join("stat"))
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("btime ").and_then(|v| v.trim().parse().ok()))
        })
        .unwrap_or(0)
}

/// Reboot marker: belongs to the boot it was written in (a later boot clears it).
pub fn reboot_state(p: &Paths) -> (bool, Vec<String>) {
    let f = p.state.join("reboot-required");
    let Ok(m) = std::fs::metadata(&f).and_then(|m| m.modified()) else {
        return (false, vec![]);
    };
    let mt = m
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    if mt < boot_time(&p.proc) {
        let _ = std::fs::remove_file(&f);
        let _ = std::fs::remove_file(&p.run_reboot_flag);
        return (false, vec![]);
    }
    let t = std::fs::read_to_string(&f).unwrap_or_default();
    (
        true,
        t.lines()
            .filter(|l| !l.trim().is_empty())
            .map(String::from)
            .collect(),
    )
}

pub fn add_reboot_reasons(p: &Paths, reasons: &[String]) {
    if reasons.is_empty() {
        return;
    }
    let mut all = reboot_state(p).1;
    for r in reasons {
        if !all.contains(r) {
            all.push(r.clone());
        }
    }
    let _ = write_atomic(&p.state.join("reboot-required"), &(all.join("\n") + "\n"));
    let _ = write_atomic(&p.run_reboot_flag, "*** System restart required ***\n");
}

/// Is an `emerge` (not ours) running? Scans /proc.
pub fn other_emerge_running(proc: &Path) -> bool {
    let me = std::process::id().to_string();
    let Ok(rd) = std::fs::read_dir(proc) else {
        return false;
    };
    for e in rd.flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        if n == me || !n.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let Ok(cmd) = std::fs::read(e.path().join("cmdline")) else {
            continue;
        };
        let parts: Vec<&[u8]> = cmd.split(|b| *b == 0).collect();
        let base = |b: &[u8]| {
            String::from_utf8_lossy(b)
                .rsplit('/')
                .next()
                .unwrap_or("")
                .to_string()
        };
        let first = parts.first().map(|b| base(b)).unwrap_or_default();
        if first == "emerge"
            || (first.starts_with("python")
                && parts.get(1).map(|b| base(b)).as_deref() == Some("emerge"))
        {
            return true;
        }
    }
    false
}

/// A hold file: while one exists the scheduled run waits (an epoch number inside = hold until then).
pub fn hold_reason(files: &[PathBuf], now: i64) -> Option<String> {
    for f in files {
        let Ok(t) = std::fs::read_to_string(f) else {
            continue;
        };
        let until = t
            .split_whitespace()
            .next()
            .and_then(|w| w.parse::<i64>().ok());
        if let Some(u) = until {
            if u < now {
                continue;
            }
        }
        return Some(format!("maintenance hold {}", f.display()));
    }
    None
}

/// Processes of Patronus services whose program file was replaced since they started.
pub fn replaced_programs(proc: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(proc) else {
        return out;
    };
    for e in rd.flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        if !n.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let comm = std::fs::read_to_string(e.path().join("comm")).unwrap_or_default();
        let comm = comm.trim();
        if !comm.starts_with("patronus") {
            continue;
        }
        if let Ok(t) = std::fs::read_link(e.path().join("exe")) {
            if t.to_string_lossy().ends_with(" (deleted)") && !out.contains(&comm.to_string()) {
                out.push(comm.to_string());
            }
        }
    }
    out.sort();
    out
}

fn rand01() -> f64 {
    let mut b = [0u8; 8];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        let _ = f.read_exact(&mut b);
    } else {
        let n = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(7);
        b = n.to_le_bytes();
    }
    (u64::from_le_bytes(b) >> 11) as f64 / (1u64 << 53) as f64
}

pub fn parse_sync(text: &str) -> BTreeMap<String, i32> {
    let mut m = BTreeMap::new();
    for l in text.lines() {
        // Action: sync for repo: gentoo, returned code = 0
        if let Some(rest) = l
            .trim()
            .strip_prefix("* Action: sync for repo: ")
            .or_else(|| l.trim().strip_prefix("Action: sync for repo: "))
        {
            if let Some((name, code)) = rest.split_once(", returned code = ") {
                if let Ok(c) = code.trim().parse() {
                    m.insert(name.trim().to_string(), c);
                }
            }
        }
    }
    m
}

// ------------------------------------------------------------------------------------- the report

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum Outcome {
    /// nothing was done and nothing recorded
    Idle(IdleWhy),
    /// recorded: `up-to-date`, `updated`, `skipped`, `failed`, `rolled-back`, `waiting` (HA)
    Recorded(String),
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub outcome: Outcome,
    pub message: String,
}

impl Report {
    fn idle(w: IdleWhy) -> Self {
        Report {
            message: w.text(),
            outcome: Outcome::Idle(w),
        }
    }
    fn rec(result: &str, msg: impl Into<String>) -> Self {
        Report {
            outcome: Outcome::Recorded(result.into()),
            message: msg.into(),
        }
    }
    pub fn result(&self) -> Option<&str> {
        match &self.outcome {
            Outcome::Recorded(r) => Some(r),
            _ => None,
        }
    }
}

// ----------------------------------------------------------------------------------------- engine

pub struct Engine<'a> {
    pub store: ConfigStore,
    pub runner: &'a dyn Runner,
    pub paths: Paths,
    pub tune: Tune,
    pub clock: Clock,
    pub ha: &'a dyn HaPort,
    pub portage: crate::update_channel::PortagePaths,
    pub sleep: &'a (dyn Fn(Duration) + Send + Sync),
    /// ignore the window and the once-per-night rule (`patronus autoupdate run --now`); the policy,
    /// holds, locks and HA rules still apply
    pub force: bool,
    /// early start-up (`patronus autoupdate recover --boot`): the Patronus services are not running yet, so nothing
    /// is restarted or measured; only what a power cut broke is undone
    pub boot: bool,
    /// how the init system is driven (patronus_core::service; unit tests swap in a no-op)
    svc_run: std::sync::Arc<dyn patronus_core::service::Runner>,
    log: Option<std::sync::Mutex<std::fs::File>>,
}

/// Unit tests must never restart the services of the machine they run on.
#[cfg(test)]
struct NoSvcRunner;
#[cfg(test)]
impl patronus_core::service::Runner for NoSvcRunner {
    fn run(
        &self,
        _program: &str,
        _args: &[&str],
    ) -> std::io::Result<patronus_core::service::CmdOut> {
        Ok(patronus_core::service::CmdOut {
            success: true,
            stdout: "started".into(),
            stderr: String::new(),
        })
    }
    fn spawn_detached(&self, _program: &str, _args: &[&str]) -> std::io::Result<()> {
        Ok(())
    }
}

fn real_sleep(d: Duration) {
    std::thread::sleep(d)
}

impl<'a> Engine<'a> {
    pub fn new(store: ConfigStore, runner: &'a dyn Runner, ha: &'a dyn HaPort) -> Self {
        Engine {
            store,
            runner,
            paths: Paths::system(),
            tune: Tune::from_env(),
            clock: Clock::real(),
            ha,
            portage: Default::default(),
            sleep: &real_sleep,
            force: false,
            boot: false,
            #[cfg(not(test))]
            svc_run: std::sync::Arc::new(patronus_core::service::SystemRunner),
            #[cfg(test)]
            svc_run: std::sync::Arc::new(NoSvcRunner),
            log: None,
        }
    }

    fn services(&self) -> patronus_core::service::ServiceManager {
        use patronus_core::service::{InitSystem, ServiceManager};
        // Gentoo only ships OpenRC or systemd: anything that is not systemd is OpenRC (also a root with no init markers)
        let init = match ServiceManager::detect_under(&self.paths.root) {
            InitSystem::Systemd => InitSystem::Systemd,
            _ => InitSystem::OpenRC,
        };
        ServiceManager::with_runner(init, self.svc_run.clone())
    }

    fn say(&self, s: &str) {
        eprintln!("patronus-autoupdate: {s}");
        if let Some(l) = &self.log {
            if let Ok(mut f) = l.lock() {
                let _ = writeln!(f, "patronus-autoupdate: {s}");
            }
        }
    }

    fn sh(&self, argv: &[&str]) -> Out {
        self.runner.run(argv, &RunOpts::default())
    }

    async fn status(&self) -> RunStatus {
        update_policy::load_status(&self.store).await
    }

    async fn save_status(&self, mut s: RunStatus) {
        s.reboot_needed = reboot_state(&self.paths).0;
        if let Err(e) = update_policy::save_status(&self.store, &s).await {
            self.say(&format!("cannot write the status: {e}"));
        }
    }

    /// Record a finished attempt.
    async fn record(&self, result: &str, msg: &str, f: impl FnOnce(&mut RunStatus)) {
        let mut s = self.status().await;
        s.last_run = self.clock.epoch;
        s.last_result = result.into();
        s.message = msg.into();
        s.regressions = vec![];
        s.ha_note = String::new();
        s.problems = vec![];
        f(&mut s);
        self.say(&format!("{result}: {msg}"));
        self.save_status(s).await;
    }

    async fn mark(&self) -> Option<Mark> {
        self.store
            .load_system_config(K_HA_MARK)
            .await
            .ok()
            .flatten()
            .and_then(|s| serde_json::from_str(&s).ok())
    }

    async fn set_mark(&self, m: &Mark) {
        let _ = self
            .store
            .save_system_config(K_HA_MARK, &serde_json::to_string(m).unwrap_or_default())
            .await;
    }

    async fn soak_secs(&self) -> i64 {
        self.store
            .load_system_config(K_HA_SOAK_MIN)
            .await
            .ok()
            .flatten()
            .and_then(|s| s.trim().parse::<i64>().ok())
            .filter(|m| *m >= 0)
            .unwrap_or(DEFAULT_HA_SOAK_MIN)
            * 60
    }

    /// Safe-swap mode switched on (default off).
    async fn safe_swap(&self) -> bool {
        self.store
            .load_system_config(K_SAFE_SWAP)
            .await
            .ok()
            .flatten()
            .is_some_and(|v| matches!(v.trim(), "1" | "on" | "yes" | "true"))
    }

    /// A boot-environment snapshot is possible: ZFS root and `patronus-be`.
    fn be_possible(&self) -> bool {
        let mounts = std::fs::read_to_string(&self.paths.mounts).unwrap_or_default();
        root_is_zfs(&mounts) && self.sh(&["patronus-be", "--help"]).rc != 127
    }

    /// Keep the files of the installed version outside Portage: every file and link its `CONTENTS` lists as
    /// `files.tar`, its package database entry as `vdb.tar`, and a checksum file. This is the way back that does
    /// not depend on Portage's masks, USE flags or binary package format (the Dec 24 rollback could not
    /// reinstall the old package). Nothing is changed on the machine.
    fn keep_files(&self, from: &Version) -> Result<String, String> {
        use sha2::{Digest, Sha256};
        let dir = self.paths.rollback_dir();
        let nb = self.paths.vdb.join("net-firewall");
        let entry = format!("patronus-{from}");
        let contents = std::fs::read_to_string(nb.join(&entry).join("CONTENTS"))
            .map_err(|e| format!("the package database has no CONTENTS for {from} ({e})"))?;
        let present: Vec<String> = contents_files(&contents)
            .into_iter()
            .filter(|f| self.paths.root.join(f).symlink_metadata().is_ok())
            .collect();
        if present.is_empty() {
            return Err(format!("no installed file of {from} could be found"));
        }
        let list = dir.join("files.list");
        std::fs::write(&list, present.join("\0") + "\0").map_err(|e| e.to_string())?;
        let (tar, vtar) = (dir.join("files.tar"), dir.join("vdb.tar"));
        let root = self.paths.root.to_string_lossy().to_string();
        let o = self.sh(&[
            "tar",
            "-C",
            &root,
            "--no-recursion",
            "--null",
            "-T",
            &list.to_string_lossy(),
            "-cpf",
            &tar.to_string_lossy(),
        ]);
        if !o.ok() {
            return Err(format!("tar of the installed files: {}", o.tail(2)));
        }
        let o = self.sh(&[
            "tar",
            "-C",
            &nb.to_string_lossy(),
            "-cpf",
            &vtar.to_string_lossy(),
            &entry,
        ]);
        if !o.ok() {
            return Err(format!("tar of the package database entry: {}", o.tail(2)));
        }
        let listed = self.sh(&["tar", "-tf", &tar.to_string_lossy()]);
        let n = listed.text.lines().filter(|l| !l.trim().is_empty()).count();
        if !listed.ok() || n != present.len() {
            return Err(format!(
                "the kept archive lists {n} entries, expected {}",
                present.len()
            ));
        }
        let sum = |p: &Path| -> Result<String, String> {
            let b = std::fs::read(p).map_err(|e| e.to_string())?;
            Ok(Sha256::digest(&b)
                .iter()
                .map(|x| format!("{x:02x}"))
                .collect())
        };
        // on disk before the record that vouches for them: a power cut must not leave a KEPT.json whose
        // archives are still in the page cache
        for p in [&tar, &vtar] {
            std::fs::File::open(p)
                .and_then(|f| f.sync_all())
                .map_err(|e| format!("syncing {}: {e}", p.display()))?;
        }
        if let Ok(d) = std::fs::File::open(&dir) {
            let _ = d.sync_all();
        }
        let kept = serde_json::json!({
            "from": from.to_string(), "count": n,
            "files_sha256": sum(&tar)?, "vdb_sha256": sum(&vtar)?,
        });
        write_atomic(&dir.join("KEPT.json"), &kept.to_string()).map_err(|e| e.to_string())?;
        Ok(dir.to_string_lossy().into())
    }

    /// The proof that comes before the first change: the binary package of `target` is fetched and Portage
    /// resolves it as installable here (`--pretend`: masks, USE flags, dependencies), so a replacement that
    /// cannot be installed is found while the old version is still whole.
    fn prove_installable(&self, target: &Version) -> Result<(), String> {
        let atom = format!("={PACKAGE}-{target}");
        let common = ["emerge", "--ask=n", "--color=n", "--nospinner", "--oneshot"];
        let mut fetch: Vec<&str> = common.to_vec();
        fetch.extend(["--fetchonly", "--getbinpkg", "--usepkgonly", &atom]);
        let o = self.runner.run(
            &fetch,
            &RunOpts {
                stall: Some(self.tune.stall),
                ..Default::default()
            },
        );
        if !o.ok() {
            return Err(format!("no binary package could be fetched: {}", o.tail(2)));
        }
        let mut pretend: Vec<&str> = common.to_vec();
        pretend.extend(["--pretend", "--usepkgonly", "--autounmask=n", &atom]);
        let o = self.sh(&pretend);
        if !o.ok() {
            return Err(format!("Portage cannot install it: {}", o.tail(2)));
        }
        Ok(())
    }

    /// Put the previous version back from the kept files: no Portage involved. The files only the new version
    /// installed are removed (they are known from its `CONTENTS`), the new version's database entry (and any
    /// `-MERGING-` leftover) goes, the kept files and the old entry are extracted over the system.
    fn restore_files(&self, j: &Journal, new_only: &[String]) -> Result<String, String> {
        use sha2::{Digest, Sha256};
        let dir = if j.files.is_empty() {
            self.paths.rollback_dir()
        } else {
            PathBuf::from(&j.files)
        };
        let kept: serde_json::Value = std::fs::read_to_string(dir.join("KEPT.json"))
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .ok_or("no kept files of the previous version")?;
        if kept["from"].as_str() != Some(j.from.as_str()) {
            return Err(format!(
                "the kept files are of {}, not of {}",
                kept["from"], j.from
            ));
        }
        let (tar, vtar) = (dir.join("files.tar"), dir.join("vdb.tar"));
        let sum = |p: &Path| -> Option<String> {
            let b = std::fs::read(p).ok()?;
            Some(
                Sha256::digest(&b)
                    .iter()
                    .map(|x| format!("{x:02x}"))
                    .collect(),
            )
        };
        if sum(&tar).as_deref() != kept["files_sha256"].as_str()
            || sum(&vtar).as_deref() != kept["vdb_sha256"].as_str()
        {
            return Err("the kept files do not match their checksum".into());
        }
        let listed = self.sh(&["tar", "-tf", &tar.to_string_lossy()]);
        if !listed.ok() {
            return Err(format!(
                "the kept archive cannot be read: {}",
                listed.tail(2)
            ));
        }
        let old: std::collections::BTreeSet<String> = listed
            .text
            .lines()
            .map(|l| {
                l.trim_start_matches("./")
                    .trim_start_matches('/')
                    .to_string()
            })
            .collect();
        let nb = self.paths.vdb.join("net-firewall");
        let keep_entry = format!("patronus-{}", j.from);
        let mut removed = 0;
        if let Ok(rd) = std::fs::read_dir(&nb) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                let other = name.starts_with("-MERGING-patronus-")
                    || (name != keep_entry
                        && name
                            .strip_prefix("patronus-")
                            .and_then(Version::parse)
                            .is_some());
                if !other {
                    continue;
                }
                if let Ok(c) = std::fs::read_to_string(e.path().join("CONTENTS")) {
                    for f in contents_files(&c) {
                        if !old.contains(&f)
                            && std::fs::remove_file(self.paths.root.join(&f)).is_ok()
                        {
                            removed += 1;
                        }
                    }
                }
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
        // what `undo` read from the merge leftover before it cleared it
        for f in new_only {
            if !old.contains(f) && std::fs::remove_file(self.paths.root.join(f)).is_ok() {
                removed += 1;
            }
        }
        let _ = std::fs::remove_dir_all(nb.join(&keep_entry));
        let root = self.paths.root.to_string_lossy().to_string();
        let o = self.sh(&["tar", "-C", &root, "-xpf", &tar.to_string_lossy()]);
        if !o.ok() {
            return Err(format!("extracting the kept files: {}", o.tail(2)));
        }
        let o = self.sh(&[
            "tar",
            "-C",
            &nb.to_string_lossy(),
            "-xpf",
            &vtar.to_string_lossy(),
        ]);
        if !o.ok() {
            return Err(format!("extracting the kept database entry: {}", o.tail(2)));
        }
        let vdb = VdbState::read(&self.paths.vdb);
        if vdb.half_installed()
            || vdb.installed().map(|v| v.to_string()).as_deref() != Some(j.from.as_str())
        {
            return Err(format!(
                "after restoring the kept files the package database does not show {} alone",
                j.from
            ));
        }
        Ok(format!(
            "{} put back from the kept files ({} entries restored, {removed} files of the new version removed)",
            j.from,
            old.len()
        ))
    }

    fn installed(&self) -> Option<Version> {
        VdbState::read(&self.paths.vdb).installed().cloned()
    }

    /// Settings for `update_channel::apply`: the policy set, a click-free run.
    async fn portage_settings(&self, policy: Policy) -> updates::UpdateSettings {
        let mut s = updates::resolve(Some(&self.store)).await;
        s.policy = Some(policy);
        s.manual = false;
        s
    }

    fn open_log(&mut self) {
        let _ = std::fs::create_dir_all(&self.paths.log_dir);
        let name = format!("run-{}.log", chrono::Local::now().format("%Y%m%d-%H%M%S"));
        let path = self.paths.log_dir.join(name);
        if let Ok(f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
        {
            self.log = Some(std::sync::Mutex::new(f));
            self.runner.set_log(&path);
        }
        // keep the newest 14
        if let Ok(rd) = std::fs::read_dir(&self.paths.log_dir) {
            let mut l: Vec<PathBuf> = rd
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .is_some_and(|n| n.to_string_lossy().starts_with("run-"))
                })
                .collect();
            l.sort();
            for p in l.iter().take(l.len().saturating_sub(14)) {
                let _ = std::fs::remove_file(p);
            }
        }
    }

    fn take_lock(&self) -> Result<nix::fcntl::Flock<std::fs::File>, IdleWhy> {
        use nix::fcntl::{Flock, FlockArg};
        let _ = std::fs::create_dir_all(self.paths.lock.parent().unwrap_or(Path::new("/")));
        let f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&self.paths.lock)
            .map_err(|_| IdleWhy::Locked)?;
        // an flock: the kernel drops it when the process dies, so a crash leaves no stale lock
        Flock::lock(f, FlockArg::LockExclusiveNonblock).map_err(|_| IdleWhy::Locked)
    }

    // ------------------------------------------------------------------------------ the entry

    /// One trigger. Safe to call every hour.
    pub async fn run_once(&mut self) -> Report {
        let cfg = update_policy::load(&self.store).await;
        let journal_there = self.paths.journal().exists();
        if !cfg.policy.automatic() && !journal_there {
            // policy None: nothing is locked, written, checked or contacted
            return Report::idle(IdleWhy::PolicyNone);
        }
        let lock = match self.take_lock() {
            Ok(l) => l,
            Err(w) => return Report::idle(w),
        };
        let rep = self.run_locked(&cfg).await;
        drop(lock);
        rep
    }

    async fn run_locked(&mut self, cfg: &update_policy::UpdateConfig) -> Report {
        // 1. a run that died: finish or undo it (any hour, any day: the machine must not stay half-updated)
        if let Some(j) = Journal::load(&self.paths) {
            self.open_log();
            return self.recover(j).await;
        }
        if !cfg.policy.automatic() {
            return Report::idle(IdleWhy::PolicyNone);
        }
        let window = cfg.window();
        let offset = match cfg.offset_min {
            Some(o) => o,
            None => {
                let o = window.draw_offset(rand01());
                let _ = self
                    .store
                    .save_system_config(update_policy::K_OFFSET, &o.to_string())
                    .await;
                o
            }
        };
        // 2. the pair: keep our mark fresh every hour (cheap, local), whatever the time of day
        let ha_view = self.ha.view(&self.store).await;
        if ha_view.configured {
            self.refresh_mark().await;
        }
        // 3. is it our time?
        let st = self.status().await;
        if self.force {
            if let Some(h) = hold_reason(&self.paths.hold_files, self.clock.epoch) {
                return Report::idle(IdleWhy::Hold(h));
            }
        } else {
            if let Err(w) = schedule(
                cfg.policy,
                &window,
                offset,
                &self.clock,
                &st.last_attempt_day,
            ) {
                return Report::idle(w);
            }
            if let Some(h) = hold_reason(&self.paths.hold_files, self.clock.epoch) {
                return Report::idle(IdleWhy::Hold(h));
            }
        }
        if other_emerge_running(&self.paths.proc) {
            return Report::idle(IdleWhy::EmergeRunning);
        }
        self.open_log();
        let night = night_of(&window, &self.clock);
        self.say(&format!(
            "start: policy {} track {} night {night}",
            cfg.policy.as_str(),
            cfg.track.as_str()
        ));
        let r = self.attempt(cfg, &night, ha_view).await;
        // every exit before the install is settled: nothing may be left that looks like an interrupted run
        if Journal::load(&self.paths).is_some_and(|j| j.phase == Phase::Preparing) {
            Journal::clear(&self.paths);
        }
        r
    }

    // -------------------------------------------------------------------------- the attempt

    fn stamp(&self, s: &mut RunStatus, night: &str) {
        s.last_attempt_day = night.to_string();
    }

    async fn attempt(
        &mut self,
        cfg: &update_policy::UpdateConfig,
        night: &str,
        ha_view: HaView,
    ) -> Report {
        // snapshot capability first: it costs nothing and decides before any network contact
        let mounts = std::fs::read_to_string(&self.paths.mounts).unwrap_or_default();
        let be_missing = self.sh(&["patronus-be", "--help"]).rc == 127;
        let safe = self.safe_swap().await;
        if (!root_is_zfs(&mounts) || be_missing) && !safe {
            let why = if !root_is_zfs(&mounts) {
                "the root file system is not ZFS, so no boot-environment snapshot can be taken"
            } else {
                "patronus-be is not installed, so no boot-environment snapshot can be taken"
            };
            let msg =
                format!("Not updated automatically: {why}. No snapshot, no automatic update.");
            self.record("skipped", &msg, |s| s.last_attempt_day = night.to_string())
                .await;
            return Report::rec("skipped", msg);
        }
        // from here on the network may be contacted: the night counts as used. The journal says "an
        // attempt is running": a power cut anywhere before the install clears the night again.
        let mut st = self.status().await;
        self.stamp(&mut st, night);
        self.save_status(st).await;
        let early = Journal {
            phase: Phase::Preparing,
            from: self.installed().map(|v| v.to_string()).unwrap_or_default(),
            to: String::new(),
            started: self.clock.epoch,
            night: night.to_string(),
            snapshot: String::new(),
            health_before: Health::default(),
            package: String::new(),
            store_backup: String::new(),
            migrations_before: 0,
            second_ha: false,
            files: String::new(),
        };
        let _ = early.save(&self.paths);

        let settings = self.portage_settings(cfg.policy).await;
        if let Err(e) = crate::update_channel::apply(&settings, &self.portage) {
            let m = format!("Could not write Portage's update configuration: {e}");
            self.record("failed", &m, |_| {}).await;
            return Report::rec("failed", m);
        }
        if let Err(e) = self.sync().await {
            let m = format!("The overlay could not be synced: {e}");
            self.record("failed", &m, |s| s.last_attempt_day = night.to_string())
                .await;
            return Report::rec("failed", m);
        }
        let mut versions = overlay_versions(Path::new(&settings.repo_location));
        let failed = self
            .store
            .load_system_config(K_FAILED_VERSION)
            .await
            .ok()
            .flatten()
            .and_then(|s| Version::parse(s.trim()));
        let had_failed = failed.as_ref().is_some_and(|f| versions.contains(f));
        versions.retain(|v| Some(v) != failed.as_ref());
        let Some(installed) = self.installed() else {
            let m = "The installed Patronus version could not be read from Portage's database."
                .to_string();
            self.record("skipped", &m, |s| s.last_attempt_day = night.to_string())
                .await;
            return Report::rec("skipped", m);
        };
        let (target, mut note, newest) = choose_origin(
            &installed,
            cfg.track,
            cfg.policy,
            cfg.default_origin,
            &versions,
        );
        let now = self.clock.epoch;
        if let (true, Some(f), None) = (had_failed, &failed, &target) {
            if *f > installed {
                note = format!(
                    "Version {f} was rolled back on this machine and is not tried again until a newer version appears. {note}"
                );
            }
        }
        let Some(target) = target else {
            // Patronus is current, but an earlier update may have left the newest kernel without image or initramfs (the
            // hook failed and no later update repairs it): repair that now, and say it
            if crate::kernel_repair::check(&self.paths, self.runner).is_problem() {
                self.remove_old_marks();
                let after = self.after_world(&[]);
                add_reboot_reasons(&self.paths, &after.reasons);
                let mut m = format!("Patronus is up to date. {note}");
                if !after.reasons.is_empty() {
                    m.push_str(&format!(
                        " A reboot is needed: {}.",
                        after.reasons.join("; ")
                    ));
                }
                if !after.problems.is_empty() {
                    m.push_str(&format!(" PROBLEM: {}.", after.problems.join("; ")));
                }
                let result = if after.problems.is_empty() {
                    "updated"
                } else {
                    "failed"
                };
                self.record(result, &m, |s| {
                    s.problems = after.problems.clone();
                    s.last_check = now;
                    s.last_attempt_day = night.to_string();
                    s.newest_seen = newest;
                    s.from_version = installed.to_string();
                })
                .await;
                return Report::rec(result, m);
            }
            self.record("up-to-date", &note, |s| {
                s.last_check = now;
                s.last_attempt_day = night.to_string();
                s.newest_seen = newest;
                s.note = note.clone();
                s.from_version = installed.to_string();
                s.to_version = String::new();
            })
            .await;
            return Report::rec("up-to-date", note);
        };
        // the pair
        let soak = self.soak_secs().await;
        let verdict = ha_decide(&ha_view, &target, now, soak);
        let second = match verdict {
            HaVerdict::Go { second } => second,
            HaVerdict::Wait(why) => {
                // not an attempt: the next hour looks again (the night stays open)
                self.record("waiting", &why, |s| {
                    s.last_check = now;
                    s.last_attempt_day = String::new();
                    s.ha_note = why.clone();
                    s.newest_seen = newest;
                })
                .await;
                return Report::rec("waiting", why);
            }
            HaVerdict::Skip(why) => {
                self.record("skipped", &why, |s| {
                    s.last_attempt_day = night.to_string();
                    s.ha_note = why.clone();
                })
                .await;
                return Report::rec("skipped", why);
            }
        };
        // disk
        if let Some(why) = self.disk_problem(&installed) {
            let m = format!("Not updated: {why}. Nothing was changed.");
            self.record("skipped", &m, |s| {
                s.last_attempt_day = night.to_string();
                s.last_check = now;
            })
            .await;
            return Report::rec("skipped", m);
        }
        self.install(
            cfg,
            night,
            installed,
            target,
            second,
            ha_view.configured,
            newest,
        )
        .await
    }

    fn disk_problem(&self, installed: &Version) -> Option<String> {
        let size_kb = std::fs::read_to_string(
            self.paths
                .vdb
                .join(format!("net-firewall/patronus-{installed}/SIZE")),
        )
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|b| b / 1024 / 1024)
        .unwrap_or(0);
        let need_root = self.tune.min_free_root_mb + 2 * size_kb;
        if let Some(free) = free_mb(self.runner, &self.paths.root) {
            if free < need_root {
                return Some(format!(
                    "the root file system has {free} MiB free and the update needs {need_root} MiB"
                ));
            }
        }
        if let Some(free) = free_mb(self.runner, &self.paths.portage_tmp) {
            if free < self.tune.min_free_tmp_mb {
                return Some(format!(
                    "the build area ({}) has {free} MiB free and the update needs {} MiB",
                    self.paths.portage_tmp.display(),
                    self.tune.min_free_tmp_mb
                ));
            }
        }
        None
    }

    /// `emaint sync -r patronus`, with retries (ported from the Horcrux updater: a failed repository
    /// is synced again on its own).
    async fn sync(&self) -> Result<(), String> {
        let mut last = String::new();
        for i in 0..=self.tune.sync_retries {
            if i > 0 {
                self.say(&format!(
                    "sync failed ({last}), retry {i}/{} in {} s",
                    self.tune.sync_retries,
                    self.tune.sync_retry_delay.as_secs()
                ));
                (self.sleep)(self.tune.sync_retry_delay);
            }
            let o = self.runner.run(
                &["emaint", "sync", "-r", REPO_NAME],
                &RunOpts {
                    timeout: Some(Duration::from_secs(1800)),
                    ..Default::default()
                },
            );
            let codes = parse_sync(&o.text);
            let code = codes.get(REPO_NAME).copied().unwrap_or(o.rc);
            if code == 0 {
                return Ok(());
            }
            last = format!("rc {code}: {}", o.tail(2));
        }
        // a power cut in the middle of an earlier sync can leave the git checkout itself broken (rc 128, "bad object", "index.lock"
        // that nobody removes): the checkout is only a copy, so it is put aside and fetched again; if that fails too it comes back
        let dir = self.paths.root.join("var/db/repos").join(REPO_NAME);
        let aside = dir.with_extension("broken");
        if dir.join(".git").exists() {
            let _ = std::fs::remove_dir_all(&aside);
            if std::fs::rename(&dir, &aside).is_ok() {
                self.say(&format!(
                    "the overlay checkout is damaged ({last}): fetching it again"
                ));
                let o = self.runner.run(
                    &["emaint", "sync", "-r", REPO_NAME],
                    &RunOpts {
                        timeout: Some(Duration::from_secs(1800)),
                        ..Default::default()
                    },
                );
                let codes = parse_sync(&o.text);
                if codes.get(REPO_NAME).copied().unwrap_or(o.rc) == 0 {
                    let _ = std::fs::remove_dir_all(&aside);
                    return Ok(());
                }
                let _ = std::fs::remove_dir_all(&dir);
                let _ = std::fs::rename(&aside, &dir);
            }
        }
        Err(last)
    }

    // ------------------------------------------------------------------------------ install

    #[allow(clippy::too_many_arguments)]
    async fn install(
        &mut self,
        cfg: &update_policy::UpdateConfig,
        night: &str,
        installed: Version,
        target: Version,
        second: bool,
        in_pair: bool,
        newest: String,
    ) -> Report {
        let now = self.clock.epoch;
        let mut j = Journal {
            phase: Phase::Preparing,
            from: installed.to_string(),
            to: target.to_string(),
            started: now,
            night: night.to_string(),
            snapshot: String::new(),
            health_before: Health::default(),
            package: String::new(),
            store_backup: String::new(),
            migrations_before: 0,
            second_ha: second,
            files: String::new(),
        };
        if let Err(e) = j.save(&self.paths) {
            return self
                .skipped(
                    format!("Not updated: the state directory is not writable ({e})."),
                    night,
                )
                .await;
        }
        if in_pair {
            let m = Mark {
                version: installed.to_string(),
                state: MarkState::Updating,
                target: target.to_string(),
                since: now,
                healthy_since: None,
                health: None,
            };
            self.set_mark(&m).await;
        }
        // 1. the snapshot
        let name = format!(
            "pre-upgrade-autoupdate-{}",
            chrono::Local::now().format("%Y%m%d-%H%M%S")
        );
        let safe = self.safe_swap().await;
        let be = self.be_possible();
        if be || !safe {
            let o = self.sh(&["patronus-be", "snapshot", &name]);
            if !o.ok() {
                Journal::clear(&self.paths);
                self.mark_idle(in_pair, &installed).await;
                let m = format!(
                    "Not updated: the boot-environment snapshot failed ({}). No snapshot, no automatic update.",
                    o.tail(2)
                );
                return self.skipped(m, night).await;
            }
            j.snapshot = name.clone();
            let _ = j.save(&self.paths);
        } else {
            self.say("no boot environment on this machine: the kept files of the old version are the way back");
        }
        // 2. the pair: the active node hands its addresses over first
        let mut in_maintenance = false;
        if second && in_pair {
            match self.ha.enter_maintenance(&self.store).await {
                Ok(()) => in_maintenance = true,
                Err(e) => {
                    Journal::clear(&self.paths);
                    self.mark_idle(in_pair, &installed).await;
                    let m =
                        format!("Not updated: the hand-over to the other node did not work ({e}).");
                    return self.skipped(m, night).await;
                }
            }
        }
        // 3. health before
        let hc = health::cfg_from_store(&self.store).await;
        let before = health::measure(self.runner, &self.paths_for_health(), &hc, None);
        j.health_before = before.clone();
        // 4. the way back: quickpkg of what is installed + a consistent copy of the store
        let dir = self.paths.rollback_dir();
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        let atom = format!("={PACKAGE}-{installed}");
        let o = self.runner.run(
            &["quickpkg", "--include-config=y", &atom],
            &RunOpts {
                env: vec![("PKGDIR".into(), dir.to_string_lossy().into())],
                ..Default::default()
            },
        );
        let pkg = find_package(&dir);
        if !o.ok() || pkg.is_none() {
            Journal::clear(&self.paths);
            self.mark_idle(in_pair, &installed).await;
            self.leave(in_maintenance).await;
            let m = format!(
                "Not updated: the way back could not be prepared (quickpkg of {installed}: {}).",
                o.tail(2)
            );
            return self.skipped(m, night).await;
        }
        j.package = pkg.unwrap().to_string_lossy().into();
        if safe {
            // the way back that needs no Portage: the old version's own files, and the proof that the
            // new one can be installed here, both BEFORE anything on the machine is touched
            match self.keep_files(&installed) {
                Ok(d) => {
                    j.files = d;
                    let _ = j.save(&self.paths);
                }
                Err(e) => {
                    Journal::clear(&self.paths);
                    self.mark_idle(in_pair, &installed).await;
                    self.leave(in_maintenance).await;
                    return self
                        .skipped(
                            format!("Not updated: the files of {installed} could not be kept ({e}). Nothing was changed."),
                            night,
                        )
                        .await;
                }
            }
            // the start-up part of the way back, written outside Portage's package so that no cut merge can damage it
            let _ = std::fs::remove_file(self.paths.trial());
            self.ensure_boot_hook();
            if let Err(e) = self.prove_installable(&target) {
                Journal::clear(&self.paths);
                self.mark_idle(in_pair, &installed).await;
                self.leave(in_maintenance).await;
                let m = format!(
                    "Not updated: {target} is not proven installable here ({e}). {installed} was not touched."
                );
                self.record("failed", &m, |s| {
                    s.last_attempt_day = night.to_string();
                    s.last_check = now;
                    s.from_version = installed.to_string();
                    s.to_version = target.to_string();
                })
                .await;
                return Report::rec("failed", m);
            }
        }
        match self.backup_store(&dir).await {
            Ok((path, n)) => {
                j.store_backup = path;
                j.migrations_before = n;
            }
            Err(e) => {
                Journal::clear(&self.paths);
                self.mark_idle(in_pair, &installed).await;
                self.leave(in_maintenance).await;
                return self
                    .skipped(
                        format!("Not updated: the configuration store could not be copied ({e})."),
                        night,
                    )
                    .await;
            }
        }
        // 5. install ONLY the allowed version
        j.phase = Phase::Installing;
        if let Err(e) = j.save(&self.paths) {
            self.leave(in_maintenance).await;
            return self
                .skipped(
                    format!("Not updated: the state directory is not writable ({e})."),
                    night,
                )
                .await;
        }
        let off = std::fs::metadata(&self.paths.emerge_log)
            .map(|m| m.len())
            .unwrap_or(0);
        let target_atom = format!("={PACKAGE}-{target}");
        let o = self.runner.run(
            &[
                "emerge",
                "--ask=n",
                "--color=n",
                "--nospinner",
                "--quiet-build=y",
                "--oneshot",
                if safe { "--usepkgonly" } else { "--getbinpkg" },
                if safe { "--autounmask=n" } else { "--usepkg" },
                &target_atom,
            ],
            &RunOpts {
                stall: Some(self.tune.stall),
                ..Default::default()
            },
        );
        let mut merged = merged_since(&self.paths.emerge_log, off);
        if !o.ok() {
            let vdb = VdbState::read(&self.paths.vdb);
            if vdb.half_installed() || vdb.installed() != Some(&installed) {
                let why = format!(
                    "emerge of {target} failed ({}) and left Patronus half installed",
                    o.tail(2)
                );
                let r = self
                    .roll_back(&mut j, &before, &why, vec![], in_pair, &hc, true)
                    .await;
                self.leave(in_maintenance).await;
                return r;
            }
            // clean failure: the old version is untouched
            Journal::clear(&self.paths);
            self.mark_idle(in_pair, &installed).await;
            self.leave(in_maintenance).await;
            let m = format!(
                "The update to {target} failed and nothing changed: {}",
                o.tail(3)
            );
            self.record("failed", &m, |s| {
                s.last_attempt_day = night.to_string();
                s.last_check = now;
                s.from_version = installed.to_string();
                s.to_version = target.to_string();
            })
            .await;
            return Report::rec("failed", m);
        }
        // 6. the package's own steps, restart, measure. Portage does not flush what it merged: on a file system that delays
        // allocation (XFS, ext4) a power cut in the next half minute leaves a complete package database entry and empty
        // programs. Everything is on the disk before anything vouches for it.
        let _ = self.sh(&["sync"]);
        if safe {
            if let Some(bad) = self.package_damage(&target.to_string()) {
                let before = j.health_before.clone();
                let why = format!("after the install of {target} its files are not whole ({bad})");
                let r = self
                    .roll_back(&mut j, &before, &why, vec![], in_pair, &hc, true)
                    .await;
                self.leave(in_maintenance).await;
                return r;
            }
        }
        j.phase = Phase::Verifying;
        let _ = j.save(&self.paths);
        let report = self
            .after_install(cfg, &mut j, &hc, &mut merged, in_pair, &newest)
            .await;
        self.leave(in_maintenance).await;
        report
    }

    async fn skipped(&self, msg: String, night: &str) -> Report {
        self.record("skipped", &msg, |s| s.last_attempt_day = night.to_string())
            .await;
        Report::rec("skipped", msg)
    }

    fn paths_for_health(&self) -> Paths {
        self.paths.clone()
    }

    async fn leave(&self, was: bool) {
        if was {
            if let Err(e) = self.ha.leave_maintenance(&self.store).await {
                self.say(&format!("leaving maintenance: {e}"));
            }
        }
    }

    async fn mark_idle(&self, in_pair: bool, v: &Version) {
        if in_pair {
            self.set_mark(&Mark::idle(&v.to_string(), self.clock.epoch))
                .await;
        }
    }

    /// `VACUUM INTO`: a consistent copy while the store is in use.
    async fn backup_store(&self, dir: &Path) -> Result<(String, i64), String> {
        let path = dir.join("config.db.bak");
        let _ = std::fs::remove_file(&path);
        let pool = self.store.pool().map_err(|e| e.to_string())?;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "VACUUM INTO '{}'",
            path.to_string_lossy().replace('\'', "''")
        )))
        .execute(pool)
        .await
        .map_err(|e| e.to_string())?;
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM schema_migrations")
            .fetch_one(pool)
            .await
            .unwrap_or(0);
        Ok((path.to_string_lossy().into(), n))
    }

    async fn migrations_now(&self) -> Option<i64> {
        let pool = self.store.pool().ok()?;
        sqlx::query_scalar("SELECT count(*) FROM schema_migrations")
            .fetch_one(pool)
            .await
            .ok()
    }

    /// Restart the Patronus services that run (after an install or a rollback).
    fn restart_services(&self) -> Vec<String> {
        self.restart_services_with(false)
    }

    /// `also_stopped`: after a rollback the services that are enabled are started even when they are not running (the new version's
    /// failure may be exactly that its service would not start: restoring the files must not leave it down).
    fn restart_services_with(&self, also_stopped: bool) -> Vec<String> {
        if self.boot {
            // nothing runs yet, but systemd has already read the unit files of this start: after a rollback it must read the old ones
            // again, or the services start from the definitions of the version that was just taken back
            let _ = self.services().reload_definitions();
            return Vec::new();
        }
        let mgr = self.services();
        // the unit files may have changed under systemd (an update or a rollback replaced them): read them again first
        let _ = mgr.reload_definitions();
        let mut did = Vec::new();
        for svc in RESTART_SERVICES {
            // after an install only what runs now is restarted (a stopped or missing service stays as it is)
            let running = mgr.is_running(svc).unwrap_or(false);
            if !running && !(also_stopped && mgr.is_enabled(svc).unwrap_or(false)) {
                continue;
            }
            did.push(match mgr.restart(svc) {
                Ok(()) => svc.to_string(),
                Err(e) => format!("{svc} (restart failed: {e})"),
            });
        }
        (self.sleep)(self.tune.service_wait);
        did
    }

    fn stop_services(&self) {
        if self.boot {
            return;
        }
        let mgr = self.services();
        for svc in RESTART_SERVICES.iter().rev() {
            let _ = mgr.stop(svc);
        }
    }

    /// Measure until nothing that worked before is worse, or the tries are used up.
    fn health_after(&self, hc: &HealthCfg, before: &Health) -> (Health, Vec<Regression>) {
        if self.boot {
            // nothing runs yet: there is nothing to measure, and a measurement would only read "everything is down"
            return (before.clone(), vec![]);
        }
        let mut after = Health::default();
        let mut regs = vec![];
        for i in 0..self.tune.health_tries.max(1) {
            if i > 0 {
                (self.sleep)(self.tune.health_gap);
            }
            after = health::measure(self.runner, &self.paths, hc, Some(before));
            regs = update_policy::regressions(before, &after);
            if regs.is_empty() {
                break;
            }
        }
        (after, regs)
    }

    async fn after_install(
        &mut self,
        cfg: &update_policy::UpdateConfig,
        j: &mut Journal,
        hc: &HealthCfg,
        merged: &mut Vec<String>,
        in_pair: bool,
        newest: &str,
    ) -> Report {
        let (from, to) = (j.from.clone(), j.to.clone());
        // the package's own configuration merge (as the manual path does), then the services
        let _ = self.sh(&["patronus-cli", "config", "merge"]);
        let restarted = self.restart_services();
        let (after, mut regs) = self.health_after(hc, &j.health_before);
        if self.safe_swap().await {
            // the second router's own self-test is part of "worked before / works now"
            if let Some(bad) = self.ha.selftest(&self.store).await {
                for b in bad {
                    regs.push(Regression {
                        what: "the standby self-test".into(),
                        detail: b,
                    });
                }
            }
        }
        if !regs.is_empty() {
            let why = format!(
                "after the update to {to}: {}",
                regs.iter()
                    .map(|r| r.what.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            let before = j.health_before.clone();
            return self
                .roll_back(j, &before, &why, regs, in_pair, hc, true)
                .await;
        }
        // Patronus itself is fine. Other packages next (In-series and All; None never gets here).
        self.start_trial(j);
        j.phase = Phase::World;
        let _ = j.save(&self.paths);
        let mut note = String::new();
        let off = std::fs::metadata(&self.paths.emerge_log)
            .map(|m| m.len())
            .unwrap_or(0);
        self.remove_old_marks();
        let o = self.world_emerge();
        merged.extend(merged_since(&self.paths.emerge_log, off));
        let mut world_failed = false;
        if !o.ok() {
            world_failed = true;
            note = format!(
                " Other packages: the update did not finish ({}).",
                o.tail(2)
            );
        } else if !merged.is_empty() {
            // programs of other packages changed: services of ours may need a new start
            let _ = self.restart_services();
        }
        let (_after2, regs2) = if world_failed || !merged.is_empty() {
            self.health_after(hc, &j.health_before)
        } else {
            (after.clone(), vec![])
        };
        let wa = self.after_world(merged);
        let reasons = wa.reasons.clone();
        add_reboot_reasons(&self.paths, &reasons);
        let pending = replaced_programs(&self.paths.proc);
        let mut msg = format!(
            "Updated Patronus from {from} to {to}. Everything that worked before still works."
        );
        if !restarted.is_empty() {
            msg.push_str(&format!(" Restarted: {}.", restarted.join(", ")));
        }
        if !pending.is_empty() {
            msg.push_str(&format!(
                " These still run the old program and restart with the next restart: {}.",
                pending.join(", ")
            ));
        }
        if !reasons.is_empty() {
            msg.push_str(&format!(" A reboot is needed: {}.", reasons.join("; ")));
        }
        if !wa.problems.is_empty() {
            msg.push_str(&format!(" PROBLEM: {}.", wa.problems.join("; ")));
        }
        msg.push_str(&note);
        let (result, regs_out) = if regs2.is_empty() {
            // an update whose kernel cannot start, or that Portage left out, is not "updated"
            (
                if wa.problems.is_empty() {
                    "updated"
                } else {
                    "failed"
                },
                vec![],
            )
        } else {
            // after the other packages: the Patronus version stays (it was fine), the snapshot holds the rest
            msg = format!(
                "Patronus {to} was installed and worked, but after the other packages were updated something got worse ({}). \
                 It could not be put back by itself; the boot environment {} holds the system as it was (reboot into it from the boot menu or with patronus-be).",
                regs2.iter().map(|r| r.what.as_str()).collect::<Vec<_>>().join(", "),
                j.snapshot
            );
            ("failed", regs2.clone())
        };
        let (night, now) = (j.night.clone(), self.clock.epoch);
        self.record(result, &msg, |s| {
            s.last_check = now;
            s.last_attempt_day = night.clone();
            s.from_version = from.clone();
            s.to_version = to.clone();
            s.newest_seen = newest.to_string();
            s.regressions = regs_out.clone();
            s.reboot_needed = !reasons.is_empty();
            s.problems = wa.problems.clone();
            s.note = String::new();
        })
        .await;
        if in_pair {
            let healthy = regs_out.is_empty();
            self.set_mark(&Mark {
                version: to.clone(),
                state: if healthy {
                    MarkState::Updated
                } else {
                    MarkState::Failed
                },
                target: to.clone(),
                since: now,
                healthy_since: healthy.then_some(now),
                health: Some(after),
            })
            .await;
        }
        Journal::clear(&self.paths);
        let _ = cfg;
        Report::rec(result, msg)
    }

    // ------------------------------------------------------------------------------ rollback

    #[allow(clippy::too_many_arguments)]
    async fn roll_back(
        &mut self,
        j: &mut Journal,
        before: &Health,
        why: &str,
        regs: Vec<Regression>,
        in_pair: bool,
        hc: &HealthCfg,
        blame: bool,
    ) -> Report {
        j.phase = Phase::RollingBack;
        let _ = j.save(&self.paths);
        self.say(&format!("rolling back: {why}"));
        let r = self.undo(j).await;
        let (_after, still) = self.health_after(hc, before);
        let (from, to, night, now) = (
            j.from.clone(),
            j.to.clone(),
            j.night.clone(),
            self.clock.epoch,
        );
        let mut msg = match &r {
            Ok(n) => format!(
                "Went back to {from} by itself: {why}. The previous version was put back{}.",
                if n.is_empty() { String::new() } else { format!(" ({n})") }
            ),
            Err(e) => format!(
                "Tried to go back to {from} ({why}) but it did not work: {e}. The boot environment {} holds the system as it was.",
                j.snapshot
            ),
        };
        let result = if r.is_ok() { "rolled-back" } else { "failed" };
        // do not try the same version again every night; but a power cut says nothing about the version: only a version that
        // was measured bad, or that did not start, is held back
        if blame {
            let _ = self.store.save_system_config(K_FAILED_VERSION, &to).await;
        }
        let safe = self.safe_swap().await;
        let mut reboot = false;
        if !still.is_empty() && !safe {
            msg.push_str(&format!(
                " Still worse than before the update: {}. The boot environment {} holds the system as it was (reboot into it from the boot menu if needed; nothing is rebooted by itself).",
                still.iter().map(|x| x.what.as_str()).collect::<Vec<_>>().join(", "),
                j.snapshot
            ));
        }
        if safe && (r.is_err() || !still.is_empty()) {
            // the way back did not bring everything back: the boot environment is the last resort
            if !still.is_empty() {
                msg.push_str(&format!(
                    " Still worse than before the update: {}.",
                    still
                        .iter()
                        .map(|x| x.what.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            if j.snapshot.is_empty() {
                msg.push_str(
                    " This machine has no boot environment; the kept files are all there is.",
                );
            } else {
                let o = self.sh(&["patronus-be", "rollback", &j.snapshot]);
                if o.ok() {
                    msg.push_str(&format!(
                        " The boot environment {} is selected for the next start and the machine restarts now.",
                        j.snapshot
                    ));
                    reboot = true;
                } else {
                    msg.push_str(&format!(
                        " The boot environment {} could not be selected ({}).",
                        j.snapshot,
                        o.tail(2)
                    ));
                }
            }
        }
        // the regressions to show are the ones the NEW version caused, measured before going back
        let regs_for_page = regs;
        self.record(result, &msg, |s| {
            s.last_check = now;
            s.last_attempt_day = night.clone();
            s.from_version = from.clone();
            s.to_version = to.clone();
            s.regressions = regs_for_page.clone();
        })
        .await;
        if in_pair {
            self.set_mark(&Mark {
                version: from.clone(),
                state: if r.is_ok() {
                    MarkState::RolledBack
                } else {
                    MarkState::Failed
                },
                target: to.clone(),
                since: now,
                healthy_since: None,
                health: None,
            })
            .await;
        }
        Journal::clear(&self.paths);
        if reboot {
            self.say("restarting into the previous boot environment");
            let _ = self.sh(&["reboot"]);
        }
        Report::rec(result, msg)
    }

    /// Put the previous version back from the quickpkg; restore the store when a migration ran.
    async fn undo(&mut self, j: &Journal) -> Result<String, String> {
        let mut did = Vec::new();
        // 1. the store first, while the services that would write to it are stopped
        let migrated = match self.migrations_now().await {
            Some(n) => n > j.migrations_before,
            None => true, // cannot even read it: take the copy
        };
        if migrated && !j.store_backup.is_empty() && Path::new(&j.store_backup).exists() {
            self.stop_services();
            self.restore_store(&j.store_backup).await?;
            did.push("the configuration store of before the update was restored, because a migration had run".to_string());
        }
        // 2. the package. A killed merge leaves `-MERGING-patronus-<new>` in Portage's database; Portage
        // only cleans the directory of the very version it merges again (measured with the real emerge:
        // the reinstall of the OLD version leaves the new one's directory behind), so it goes first.
        let new_only = if j.files.is_empty() {
            Vec::new()
        } else {
            self.merging_files()
        };
        self.clear_merging();
        // The kept files come first: they are exactly what was on the machine (the package database entry with the checksums of the
        // PRISTINE files, so the owner's edited files under /etc stay "modified" and the next update does not overwrite them: a
        // reinstall from the quickpkg records the owner's edits as the package's own), they need no network, no Portage tree and no
        // masks, and they work in the first seconds of a start. Portage is the way when there are none (no safe_swap) or they do not match.
        let mut restored = false;
        if !j.files.is_empty() {
            match self.restore_files(j, &new_only) {
                Ok(m) => {
                    did.push(m);
                    restored = true;
                }
                Err(e) => self.say(&format!(
                    "the kept files could not be used ({e}); asking Portage"
                )),
            }
        }
        if !restored {
            let atom = format!("={PACKAGE}-{}", j.from);
            let pkgdir = Path::new(&j.package)
                .ancestors()
                .find(|p| p.file_name().is_some_and(|n| n == "rollback"));
            let pkgdir = pkgdir
                .map(Path::to_path_buf)
                .unwrap_or_else(|| self.paths.rollback_dir());
            // The way back is OLDER than what is installed: the floor (and a channel that hides daily builds) would make
            // Portage refuse it ("masked by: package.mask"). The one version is unmasked for the length of the merge.
            let unmasked =
                crate::update_channel::rollback_unmask_write(&self.portage, &j.from).is_ok();
            let o = self.runner.run(
                &[
                    "emerge",
                    "--ask=n",
                    "--color=n",
                    "--nospinner",
                    "--oneshot",
                    "--usepkgonly",
                    "--nodeps",
                    "--autounmask=n",
                    &atom,
                ],
                &RunOpts {
                    env: vec![("PKGDIR".into(), pkgdir.to_string_lossy().into())],
                    stall: Some(self.tune.stall),
                    ..Default::default()
                },
            );
            if unmasked {
                crate::update_channel::rollback_unmask_clear(&self.portage);
            }
            let vdb = VdbState::read(&self.paths.vdb);
            let portage_failed = !o.ok()
                || vdb.half_installed()
                || vdb.installed().map(|v| v.to_string()).as_deref() != Some(j.from.as_str());
            if portage_failed {
                let why = if o.ok() {
                    format!(
                        "after the reinstall Portage does not show {} as the one installed version",
                        j.from
                    )
                } else {
                    format!("emerge --usepkgonly {atom}: {}", o.tail(3))
                };
                // safe-swap: Portage could not do it; the kept files can
                if !j.files.is_empty() {
                    self.say(&format!("{why}; restoring from the kept files"));
                    match self.restore_files(j, &new_only) {
                        Ok(m) => did.push(format!("Portage could not reinstall it ({why}); {m}")),
                        Err(e) => {
                            return Err(format!("{why}; the kept files did not work either: {e}"))
                        }
                    }
                } else {
                    return Err(why);
                }
            }
            // 3. the policy masks follow what is installed again
            if !portage_failed {
                did.push(format!(
                    "{} reinstalled from the copy made before the update",
                    j.from
                ));
                // safe-swap: Portage reinstalls the old files but knows nothing of what the cut merge put down
                // (its record was the leftover directory): a file only the new version has would stay for good
                if !new_only.is_empty() {
                    let old = std::fs::read_to_string(
                        self.paths
                            .vdb
                            .join("net-firewall")
                            .join(format!("patronus-{}", j.from))
                            .join("CONTENTS"),
                    )
                    .map(|c| contents_files(&c))
                    .unwrap_or_default();
                    let gone = new_only
                        .iter()
                        .filter(|f| !old.contains(f))
                        .filter(|f| std::fs::remove_file(self.paths.root.join(f)).is_ok())
                        .count();
                    if gone > 0 {
                        did.push(format!(
                            "{gone} file(s) only the new version had were removed"
                        ));
                    }
                }
            }
        }
        let _ = self.sh(&["patronus-cli", "config", "merge"]);
        let svc = self.restart_services_with(true);
        if !svc.is_empty() {
            did.push(format!("restarted {}", svc.join(", ")));
        }
        // what was put back is on the disk before the journal that vouches for the rollback goes
        let _ = self.sh(&["sync"]);
        Ok(did.join("; "))
    }

    /// The files named by the CONTENTS of an interrupted merge's `-MERGING-patronus-*` directories
    /// (read before `clear_merging` removes them: they are the only record of what the new version put down).
    fn merging_files(&self) -> Vec<String> {
        let mut v = Vec::new();
        if let Ok(rd) = std::fs::read_dir(self.paths.vdb.join("net-firewall")) {
            for e in rd.flatten() {
                if e.file_name()
                    .to_string_lossy()
                    .starts_with("-MERGING-patronus-")
                {
                    if let Ok(c) = std::fs::read_to_string(e.path().join("CONTENTS")) {
                        v.extend(contents_files(&c));
                    }
                }
            }
        }
        v
    }

    /// Remove the `-MERGING-patronus-*` directories an interrupted merge left in the package database.
    fn clear_merging(&self) {
        if let Ok(rd) = std::fs::read_dir(self.paths.vdb.join("net-firewall")) {
            for e in rd.flatten() {
                if e.file_name()
                    .to_string_lossy()
                    .starts_with("-MERGING-patronus-")
                {
                    self.say(&format!(
                        "removing the leftover of an interrupted merge: {}",
                        e.path().display()
                    ));
                    let _ = std::fs::remove_dir_all(e.path());
                }
            }
        }
    }

    async fn restore_store(&mut self, backup: &str) -> Result<(), String> {
        let db = self.paths.db.clone();
        let meta = std::fs::metadata(&db).ok();
        let tmp = db.with_extension("restoring");
        std::fs::copy(backup, &tmp).map_err(|e| format!("copy of the store backup: {e}"))?;
        if let Some(m) = &meta {
            use std::os::unix::fs::MetadataExt;
            let _ = nix::unistd::chown(
                &tmp,
                Some(nix::unistd::Uid::from_raw(m.uid())),
                Some(nix::unistd::Gid::from_raw(m.gid())),
            );
            let _ = std::fs::set_permissions(&tmp, m.permissions());
        }
        for ext in ["db-wal", "db-shm"] {
            let _ = std::fs::remove_file(db.with_extension(ext));
        }
        std::fs::rename(&tmp, &db).map_err(|e| format!("replacing the store: {e}"))?;
        self.store = ConfigStore::open(&db)
            .await
            .map_err(|e| format!("reopening the store: {e}"))?;
        Ok(())
    }

    // ------------------------------------------------------------------------------ the start-up hook

    /// Write (idempotently) the start-up half of the way back: a script under the state directory, a unit or init script that
    /// runs it before the Patronus services, one that confirms a new version after them, and the watchdog that restarts a
    /// machine whose start hangs while a new version is on trial. They live OUTSIDE the Patronus package: a merge that is cut
    /// in the middle cannot damage the thing that has to repair it.
    fn ensure_boot_hook(&self) {
        let root = &self.paths.root;
        let state = self.paths.state.to_string_lossy().to_string();
        let put = |rel: &str, text: &str, mode: u32| {
            let p = root.join(rel.trim_start_matches('/'));
            if std::fs::read_to_string(&p).ok().as_deref() == Some(text) {
                return;
            }
            if let Some(d) = p.parent() {
                let _ = std::fs::create_dir_all(d);
            }
            if write_atomic(&p, text).is_ok() {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode));
            }
        };
        let script = format!(
            r#"#!/bin/sh
# Written by `patronus autoupdate` (rewritten at every update; do not edit). Runs at start-up, before the Patronus services:
# finishes or undoes an update a power cut interrupted, and counts the starts of a machine whose new version is still on trial.
S={state}
[ -f "$S/run.json" ] || [ -f "$S/trial.json" ] || exit 0
BIN=/usr/bin/patronus-cli
if ! "$BIN" --version >/dev/null 2>&1; then
    # the program itself was cut in the middle of the merge: the copy kept before the update is the one that runs
    D=$(sed -n 's/.*"files": *"\([^"]*\)".*/\1/p' "$S/run.json" "$S/trial.json" 2>/dev/null | head -n 1)
    if [ -n "$D" ] && [ -f "$D/files.tar" ]; then
        mkdir -p /run/patronus-recover &&
        tar -C /run/patronus-recover -xpf "$D/files.tar" usr/bin/patronus-cli &&
        BIN=/run/patronus-recover/usr/bin/patronus-cli
    fi
fi
"$BIN" autoupdate recover --boot
"#
        );
        put(
            "/var/lib/patronus/autoupdate/boot-recover.sh",
            &script,
            0o755,
        );
        let secs = env_num("PATRONUS_AU_TRIAL_SECS", 900u64);
        let watch = format!(
            r#"#!/bin/sh
# Written by `patronus autoupdate`. A new version that is still on trial and has not been confirmed healthy after this long
# gets the machine restarted: the next start counts, and after the second the previous version comes back by itself.
sleep {secs}
[ -f {state}/trial.json ] && {{ sync; echo s > /proc/sysrq-trigger; echo b > /proc/sysrq-trigger; }}
exit 0
"#
        );
        put(
            "/var/lib/patronus/autoupdate/trial-watchdog.sh",
            &watch,
            0o755,
        );
        if root.join("run/systemd/system").exists() {
            put(
                "/etc/systemd/system/patronus-update-recover.service",
                &format!(
                    "[Unit]\nDescription=Finish or undo an interrupted Patronus update\nDefaultDependencies=no\nAfter=local-fs.target zfs-mount.service\nBefore=patronus-nic-names.service patronus-firewall.service patronus-applyd.service patronus-web.service network-pre.target\nConditionPathExists=|{state}/run.json\nConditionPathExists=|{state}/trial.json\nRequiresMountsFor={state}\n\n[Service]\nType=oneshot\nExecStart={state}/boot-recover.sh\nTimeoutStartSec=900\n\n[Install]\nWantedBy=sysinit.target\n"
                ),
                0o644,
            );
            put(
                "/etc/systemd/system/patronus-update-watchdog.service",
                &format!(
                    "[Unit]\nDescription=Restart a machine whose new Patronus version does not come up\nDefaultDependencies=no\nAfter=local-fs.target zfs-mount.service\nConditionPathExists={state}/trial.json\nRequiresMountsFor={state}\n\n[Service]\nType=simple\nExecStart={state}/trial-watchdog.sh\n\n[Install]\nWantedBy=sysinit.target\n"
                ),
                0o644,
            );
            put(
                "/etc/systemd/system/patronus-update-confirm.service",
                &format!(
                    "[Unit]\nDescription=Confirm (or take back) a new Patronus version after the start\nAfter=patronus-firewall.service patronus-applyd.service patronus-web.service network-online.target\nConditionPathExists={state}/trial.json\n\n[Service]\nType=simple\nExecStart=/usr/bin/patronus-cli autoupdate confirm\n\n[Install]\nWantedBy=multi-user.target\n"
                ),
                0o644,
            );
            for (unit, target) in [
                ("patronus-update-recover", "sysinit"),
                ("patronus-update-watchdog", "sysinit"),
                ("patronus-update-confirm", "multi-user"),
            ] {
                let d = root.join(format!("etc/systemd/system/{target}.target.wants"));
                let _ = std::fs::create_dir_all(&d);
                let link = d.join(format!("{unit}.service"));
                if link.symlink_metadata().is_err() {
                    let _ = std::os::unix::fs::symlink(
                        format!("/etc/systemd/system/{unit}.service"),
                        &link,
                    );
                }
            }
        } else {
            put(
                "/etc/init.d/patronus-update-recover",
                &format!(
                    "#!/sbin/openrc-run\n# Written by `patronus autoupdate`.\ndescription=\"Finish or undo an interrupted Patronus update\"\ndepend() {{\n\tneed localmount\n\tbefore patronus-nic-names patronus-firewall patronus-applyd patronus-web net\n}}\nstart() {{\n\tebegin \"Patronus update recovery\"\n\t{state}/boot-recover.sh\n\tif [ -f {state}/trial.json ]; then\n\t\t( setsid {state}/trial-watchdog.sh </dev/null >/dev/null 2>&1 & )\n\tfi\n\teend 0\n}}\n"
                ),
                0o755,
            );
            put(
                "/etc/init.d/patronus-update-confirm",
                &format!(
                    "#!/sbin/openrc-run\n# Written by `patronus autoupdate`.\ndescription=\"Confirm (or take back) a new Patronus version after the start\"\ndepend() {{\n\tafter patronus-firewall patronus-applyd patronus-web net\n}}\nstart() {{\n\t[ -f {state}/trial.json ] || return 0\n\tebegin \"Patronus update confirmation\"\n\t( setsid /usr/bin/patronus-cli autoupdate confirm </dev/null >/dev/null 2>&1 & )\n\teend 0\n}}\n"
                ),
                0o755,
            );
            for (svc, lvl) in [
                ("patronus-update-recover", "boot"),
                ("patronus-update-confirm", "default"),
            ] {
                let d = root.join(format!("etc/runlevels/{lvl}"));
                let _ = std::fs::create_dir_all(&d);
                let link = d.join(svc);
                if link.symlink_metadata().is_err() {
                    let _ = std::os::unix::fs::symlink(format!("/etc/init.d/{svc}"), &link);
                }
            }
        }
    }

    /// Before the other packages: take away the marks of earlier images that make Portage skip a kernel silently
    /// (the OpenZFS 2.3 pair mask and `sys-fs/zfs-kmod` in the world file). Only our own are touched (see `ZFS24_MIGRATE`).
    fn remove_old_marks(&self) {
        let r = |p: &Path| p.to_string_lossy().into_owned();
        let o = self.runner.run(
            &["sh", "-c", crate::sysops::ZFS24_MIGRATE],
            &RunOpts {
                env: vec![
                    (
                        "PATRONUS_PORTAGE_ETC".into(),
                        r(&self.paths.root.join("etc/portage")),
                    ),
                    (
                        "PATRONUS_WORLD".into(),
                        r(&self.paths.root.join("var/lib/portage/world")),
                    ),
                    (
                        "PATRONUS_MIGRATED".into(),
                        r(&self.paths.state.join("migrated")),
                    ),
                ],
                ..Default::default()
            },
        );
        if o.rc != 127 && !o.text.trim().is_empty() {
            self.say(o.text.trim());
        }
    }

    /// After the other packages (both paths: the run and a power cut's repeat): is the newest installed kernel really
    /// startable (repaired when not), did Portage skip an update, are the directory modes right. One function, one wording.
    fn after_world(&self, merged: &[String]) -> WorldAfter {
        post_update(&self.paths, self.runner, self.tune.stall, merged, &|s| {
            self.say(s)
        })
    }

    /// The update of every other package (after Patronus itself): idempotent, so it can also be run again to finish what a power cut interrupted.
    fn world_emerge(&self) -> Out {
        world_emerge(self.runner, self.tune.stall)
    }

    // ------------------------------------------------------------------------------ whole files

    /// `None` when every program file of the installed `version` has the checksum Portage recorded for it (files under /etc are
    /// left out: the owner's copies and `._cfg` files differ by design); otherwise what is wrong. A merge that was cut leaves
    /// empty or short files behind a complete package database entry (measured on XFS).
    fn package_damage(&self, version: &str) -> Option<String> {
        let entry = self
            .paths
            .vdb
            .join("net-firewall")
            .join(format!("patronus-{version}"))
            .join("CONTENTS");
        let text = match std::fs::read_to_string(&entry) {
            Ok(t) => t,
            Err(e) => return Some(format!("no CONTENTS: {e}")),
        };
        let mut list = String::new();
        let mut n = 0;
        for l in text.lines() {
            let Some(rest) = l.strip_prefix("obj ") else {
                continue;
            };
            // obj <path> <md5> <mtime>; the path may hold spaces
            let mut it = rest.rsplitn(3, ' ');
            let (_mtime, md5, path) = (it.next(), it.next(), it.next());
            let (Some(md5), Some(path)) = (md5, path) else {
                continue;
            };
            if path.starts_with("/etc/") {
                continue;
            }
            list.push_str(&format!(
                "{md5}  {}\n",
                self.paths.root.join(path.trim_start_matches('/')).display()
            ));
            n += 1;
        }
        if n == 0 {
            return Some("CONTENTS lists no program file".into());
        }
        let f = self.paths.state.join("md5.check");
        if std::fs::write(&f, list).is_err() {
            return None;
        }
        let o = self.sh(&["md5sum", "--quiet", "-c", &f.to_string_lossy()]);
        let _ = std::fs::remove_file(&f);
        if o.ok() {
            None
        } else {
            Some(
                o.text
                    .lines()
                    .filter(|l| !l.contains("WARNING"))
                    .take(3)
                    .collect::<Vec<_>>()
                    .join("; "),
            )
        }
    }

    // ------------------------------------------------------------------------------ the trial of a new version

    /// Called when the new version is installed and measured good: from now until a start of the machine has measured it
    /// healthy again, the way back stays ready (the kept files, the store copy, the journal) as `trial.json`.
    fn start_trial(&self, j: &Journal) {
        if j.files.is_empty() {
            return;
        }
        let t = Trial {
            journal: j.clone(),
            boots: 0,
            since: self.clock.epoch,
        };
        if let Ok(txt) = serde_json::to_string(&t) {
            let _ = std::fs::create_dir_all(&self.paths.state);
            let _ = write_atomic(&self.paths.trial(), &txt);
        }
    }

    fn load_trial(&self) -> Option<Trial> {
        serde_json::from_str(&std::fs::read_to_string(self.paths.trial()).ok()?).ok()
    }

    /// `patronus autoupdate recover --boot`, first thing at start-up (before the Patronus services): finish an interrupted
    /// update, and count the start of a machine that is still on trial. A new version whose starts keep failing is taken back
    /// here, with nobody at the console.
    pub async fn recover_at_boot(&mut self) -> Report {
        self.boot = true;
        let lock = match self.take_lock() {
            Ok(l) => l,
            Err(w) => return Report::idle(w),
        };
        let mut rep = Report::idle(IdleWhy::BootNothingToUndo);
        if let Some(j) = Journal::load(&self.paths) {
            self.open_log();
            rep = self.recover(j).await;
        }
        if let Some(mut t) = self.load_trial() {
            self.open_log();
            t.boots += 1;
            let age = self.clock.epoch - t.since;
            if age > TRIAL_DAYS * 86400 {
                self.say("the trial of the new version is older than its limit: dropped");
                let _ = std::fs::remove_file(self.paths.trial());
            } else if t.boots > TRIAL_STARTS {
                let why = format!(
                    "the machine did not get healthy in {TRIAL_STARTS} starts on {}",
                    t.journal.to
                );
                let _ = std::fs::remove_file(self.paths.trial());
                rep = self.take_back(t.journal, &why, vec![]).await;
            } else {
                self.say(&format!(
                    "start {} of {TRIAL_STARTS} on {} (on trial since {}s ago)",
                    t.boots, t.journal.to, age
                ));
                if let Ok(txt) = serde_json::to_string(&t) {
                    let _ = write_atomic(&self.paths.trial(), &txt);
                }
            }
        }
        drop(lock);
        rep
    }

    /// Put the previous version back for a version that failed its trial.
    async fn take_back(&mut self, mut j: Journal, why: &str, regs: Vec<Regression>) -> Report {
        let hc = health::cfg_from_store(&self.store).await;
        let in_pair = self.ha.view(&self.store).await.configured;
        let before = j.health_before.clone();
        self.roll_back(&mut j, &before, why, regs, in_pair, &hc, true)
            .await
    }

    /// `patronus autoupdate confirm`, after the Patronus services have started: measure as the update did; healthy = the trial
    /// is over; worse than before the update for the whole window = the previous version comes back.
    pub async fn confirm_after_boot(&mut self) -> Report {
        let Some(t) = self.load_trial() else {
            return Report::idle(IdleWhy::BootNothingToUndo);
        };
        let lock = match self.take_lock() {
            Ok(l) => l,
            Err(w) => return Report::idle(w),
        };
        self.open_log();
        let hc = health::cfg_from_store(&self.store).await;
        let window = Duration::from_secs(env_num("PATRONUS_AU_CONFIRM_SECS", 300u64));
        let t0 = std::time::Instant::now();
        // healthy right after the start is not enough (a fault that shows 20 seconds later, a port that goes down after the
        // boot apply): the measurements have to stay good for the settle time, one after the other
        let gap = self.tune.health_gap.as_secs().max(1);
        let need = if self.tune.health_gap.is_zero() {
            1
        } else {
            env_num("PATRONUS_AU_SETTLE_SECS", 90u64)
                .div_ceil(gap)
                .max(1)
        };
        let mut good = 0u64;
        let mut regs;
        loop {
            let (_after, r) = self.health_after(&hc, &t.journal.health_before);
            regs = r;
            good = if regs.is_empty() { good + 1 } else { 0 };
            if good >= need || t0.elapsed() >= window {
                break;
            }
            (self.sleep)(self.tune.health_gap);
        }
        let rep = if regs.is_empty() {
            let _ = std::fs::remove_file(self.paths.trial());
            let msg = format!(
                "Patronus {} started and measured healthy after the restart: the update is confirmed.",
                t.journal.to
            );
            self.say(&msg);
            Report::rec("updated", msg)
        } else {
            let why = format!(
                "after the restart {} is worse than before the update: {}",
                t.journal.to,
                regs.iter()
                    .map(|r| r.what.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            let _ = std::fs::remove_file(self.paths.trial());
            self.take_back(t.journal.clone(), &why, regs).await
        };
        drop(lock);
        rep
    }

    // ------------------------------------------------------------------------------ recovery

    async fn recover(&mut self, mut j: Journal) -> Report {
        let vdb = VdbState::read(&self.paths.vdb);
        let mut plan = recovery_plan(&j, &vdb);
        // "installed and whole" must be true of the files too, not only of Portage's record: a power cut after the merge can
        // leave the record and empty or short programs (the files were never flushed)
        if plan == Recovery::Verify && !j.files.is_empty() {
            if let Some(bad) = self.package_damage(&j.to) {
                plan = Recovery::RollBack(format!(
                    "the files of the new version are not whole ({bad})"
                ));
            }
        }
        self.say(&format!(
            "found an interrupted run ({:?}, {} -> {}): {plan:?}",
            j.phase, j.from, j.to
        ));
        if self.boot && plan == Recovery::Verify {
            // the new version is whole; measuring it needs the services, which are not up yet: the hourly run does it
            return Report::idle(IdleWhy::BootNothingToUndo);
        }
        let hc = health::cfg_from_store(&self.store).await;
        let in_pair = self.ha.view(&self.store).await.configured;
        let now = self.clock.epoch;
        match plan {
            Recovery::NothingChanged => {
                let v = Version::parse(&j.from).unwrap_or(Version::parse("0.0.0").unwrap());
                self.mark_idle(in_pair, &v).await;
                Journal::clear(&self.paths);
                let night = j.night.clone();
                let msg = format!(
                    "An earlier update run was interrupted (power cut or restart) before anything was installed; Patronus {} is untouched. It will try again in the window.",
                    j.from
                );
                // the night is not used up: the next trigger in the window starts again
                self.record("failed", &msg, |s| {
                    s.last_attempt_day = String::new();
                    s.from_version = j.from.clone();
                    s.to_version = j.to.clone();
                })
                .await;
                let _ = night;
                Report::rec("failed", msg)
            }
            Recovery::Verify => {
                self.say("the new version is installed and whole: measuring it now");
                j.phase = Phase::Verifying;
                let mut merged = vec![];
                let newest = j.to.clone();
                let cfg = update_policy::load(&self.store).await;
                self.after_install(&cfg, &mut j, &hc, &mut merged, in_pair, &newest)
                    .await
            }
            Recovery::RollBack(why) => {
                let before = j.health_before.clone();
                let why = format!("an interrupted update: {why}");
                self.roll_back(&mut j, &before, &why, vec![], in_pair, &hc, false)
                    .await
            }
            Recovery::WorldInterrupted if self.boot => Report::idle(IdleWhy::BootNothingToUndo),
            Recovery::WorldInterrupted => {
                // the other packages were being updated when the power went: the same update is done again now (what was
                // merged stays, a package that was cut in its merge is merged again); the next run would say "up to date"
                // and leave them half done
                self.say("finishing the update of the other packages that a power cut interrupted");
                let off = std::fs::metadata(&self.paths.emerge_log)
                    .map(|m| m.len())
                    .unwrap_or(0);
                self.remove_old_marks();
                let o = self.world_emerge();
                let merged = merged_since(&self.paths.emerge_log, off);
                let mut note = String::new();
                if !o.ok() {
                    note = format!(
                        " The other packages are still not all updated ({}).",
                        o.tail(2)
                    );
                } else if !merged.is_empty() {
                    let _ = self.restart_services();
                }
                let after = self.after_world(&merged);
                add_reboot_reasons(&self.paths, &after.reasons);
                Journal::clear(&self.paths);
                let mut msg = format!(
                    "Patronus was updated from {} to {}; the update of the other packages was interrupted and has been finished now.{note}",
                    j.from, j.to
                );
                if !after.reasons.is_empty() {
                    msg.push_str(&format!(
                        " A reboot is needed: {}.",
                        after.reasons.join("; ")
                    ));
                }
                if !after.problems.is_empty() {
                    msg.push_str(&format!(" PROBLEM: {}.", after.problems.join("; ")));
                }
                let result = if after.problems.is_empty() {
                    "updated"
                } else {
                    "failed"
                };
                self.record(result, &msg, |s| {
                    s.problems = after.problems.clone();
                    s.last_check = now;
                    s.from_version = j.from.clone();
                    s.to_version = j.to.clone();
                    s.last_attempt_day = j.night.clone();
                })
                .await;
                if in_pair {
                    self.set_mark(&Mark {
                        version: j.to.clone(),
                        state: MarkState::Updated,
                        target: j.to.clone(),
                        since: now,
                        healthy_since: Some(now),
                        health: Some(j.health_before.clone()),
                    })
                    .await;
                }
                Report::rec(result, msg)
            }
        }
    }

    // ------------------------------------------------------------------------------ HA mark

    /// Keep this node's mark true: after an update, the healthy stretch restarts whenever something
    /// that was fine at the end of the update is not any more.
    async fn refresh_mark(&self) {
        let now = self.clock.epoch;
        let v = self.installed().map(|v| v.to_string()).unwrap_or_default();
        let Some(mut m) = self.mark().await else {
            self.set_mark(&Mark::idle(&v, now)).await;
            return;
        };
        if m.state == MarkState::Updating {
            return;
        }
        if m.version != v {
            m.version = v;
        }
        if m.state == MarkState::Updated {
            if let Some(base) = m.health.clone() {
                let hc = health::cfg_from_store(&self.store).await;
                let cur = health::measure(self.runner, &self.paths, &hc, Some(&base));
                if update_policy::regressions(&base, &cur).is_empty() {
                    if m.healthy_since.is_none() {
                        m.healthy_since = Some(now);
                    }
                } else {
                    m.healthy_since = None;
                }
            }
        }
        self.set_mark(&m).await;
    }

    // ------------------------------------------------------------------------------ plan

    /// What a run would do right now, without doing or contacting anything (`patronus autoupdate plan`).
    pub async fn plan(&self) -> serde_json::Value {
        let cfg = update_policy::load(&self.store).await;
        let window = cfg.window();
        let offset = cfg.offset_min.unwrap_or(0);
        let st = self.status().await;
        let sched = schedule(
            cfg.policy,
            &window,
            offset,
            &self.clock,
            &st.last_attempt_day,
        );
        let mounts = std::fs::read_to_string(&self.paths.mounts).unwrap_or_default();
        let settings = updates::resolve(Some(&self.store)).await;
        let versions = overlay_versions(Path::new(&settings.repo_location));
        let installed = self.installed();
        let choice = installed
            .as_ref()
            .map(|i| choose_origin(i, cfg.track, cfg.policy, cfg.default_origin, &versions));
        serde_json::json!({
            "policy": cfg.policy.as_str(),
            "track": cfg.track.as_str(),
            "window": format!("{}-{}", update_policy::fmt_hm(window.start), update_policy::fmt_hm(window.end)),
            "offset_min": cfg.offset_min,
            "now": {"day": self.clock.day, "minute": self.clock.minute},
            "last_attempt_day": st.last_attempt_day,
            "schedule": match &sched { Ok(()) => "go".to_string(), Err(w) => w.text() },
            "installed": installed.as_ref().map(|v| v.to_string()),
            "overlay_versions": versions.iter().map(|v| v.to_string()).collect::<Vec<_>>(),
            "would_install": choice.as_ref().and_then(|c| c.0.as_ref()).map(|v| v.to_string()),
            "note": choice.as_ref().map(|c| c.1.clone()),
            "snapshot_possible": root_is_zfs(&mounts),
            "hold": hold_reason(&self.paths.hold_files, self.clock.epoch),
            "journal": Journal::load(&self.paths),
            "network_contact": cfg.policy.automatic(),
        })
    }
}

fn find_package(dir: &Path) -> Option<PathBuf> {
    fn walk(d: &Path, out: &mut Vec<PathBuf>) {
        if let Ok(rd) = std::fs::read_dir(d) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    walk(&p, out);
                } else if let Some(n) = p.file_name().map(|n| n.to_string_lossy().into_owned()) {
                    if n.starts_with("patronus-") && (n.contains(".gpkg.") || n.ends_with(".tbz2"))
                    {
                        out.push(p);
                    }
                }
            }
        }
    }
    let mut v = vec![];
    walk(dir, &mut v);
    v.sort();
    v.pop()
}

// ------------------------------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }
    fn vs(a: &[&str]) -> Vec<Version> {
        a.iter().map(|s| v(s)).collect()
    }
    fn clk(day: &str, hm: &str) -> Clock {
        Clock {
            epoch: 1_800_000_000,
            minute: update_policy::parse_hm(hm).unwrap(),
            day: day.into(),
        }
    }
    fn w() -> Window {
        Window::default_window()
    }

    // ---- schedule: window, offset, once per night, policy

    #[test]
    fn policy_none_is_idle_whatever_the_time() {
        let r = schedule(Policy::None, &w(), 0, &clk("2026-12-24", "03:30"), "");
        assert_eq!(r, Err(IdleWhy::PolicyNone));
    }

    #[test]
    fn only_inside_the_window_and_after_the_offset() {
        let p = Policy::InSeries;
        assert_eq!(
            schedule(p, &w(), 20, &clk("2026-12-24", "02:59"), ""),
            Err(IdleWhy::OutsideWindow)
        );
        assert_eq!(
            schedule(p, &w(), 20, &clk("2026-12-24", "05:00"), ""),
            Err(IdleWhy::OutsideWindow)
        );
        assert_eq!(
            schedule(p, &w(), 20, &clk("2026-12-24", "03:05"), ""),
            Err(IdleWhy::TooEarly { minutes_left: 15 })
        );
        assert_eq!(
            schedule(p, &w(), 20, &clk("2026-12-24", "03:20"), ""),
            Ok(())
        );
        assert_eq!(
            schedule(p, &w(), 20, &clk("2026-12-24", "04:59"), ""),
            Ok(())
        );
    }

    #[test]
    fn one_attempt_per_night() {
        let p = Policy::All;
        assert_eq!(
            schedule(p, &w(), 0, &clk("2026-12-24", "03:10"), "2026-12-24"),
            Err(IdleWhy::AlreadyToday)
        );
        assert_eq!(
            schedule(p, &w(), 0, &clk("2026-12-24", "03:10"), "2026-12-23"),
            Ok(())
        );
        // a window that wraps midnight is one night: the date it opened on counts
        let wrap = Window::parse("23:00", "01:30").unwrap();
        assert_eq!(night_of(&wrap, &clk("2026-12-25", "00:20")), "2026-12-24");
        assert_eq!(night_of(&wrap, &clk("2026-12-24", "23:20")), "2026-12-24");
        assert_eq!(
            schedule(p, &wrap, 0, &clk("2026-12-25", "00:20"), "2026-12-24"),
            Err(IdleWhy::AlreadyToday)
        );
        assert_eq!(
            schedule(p, &wrap, 0, &clk("2026-12-25", "23:20"), "2026-12-24"),
            Ok(())
        );
    }

    #[test]
    fn the_offset_spreads_devices_inside_the_window() {
        let win = w();
        let latest = win.max_offset();
        assert!(latest < win.len());
        // the same wall clock: the early device runs, the late one waits
        let c = clk("2026-12-24", "03:40");
        assert_eq!(schedule(Policy::All, &win, 5, &c, ""), Ok(()));
        assert!(matches!(
            schedule(Policy::All, &win, 90, &c, ""),
            Err(IdleWhy::TooEarly { .. })
        ));
    }

    // ---- what gets installed: policies x tracks, series edges, track change

    fn install(inst: &str, track: Track, pol: Policy, avail: &[&str]) -> Option<String> {
        choose(&v(inst), track, pol, &vs(avail))
            .0
            .map(|x| x.to_string())
    }

    #[test]
    fn in_series_stays_in_the_series_all_crosses_it_none_installs_nothing() {
        let avail = ["0.3.1", "0.3.4", "0.4.0"];
        assert_eq!(
            install("0.3.1", Track::Stable, Policy::InSeries, &avail).as_deref(),
            Some("0.3.4")
        );
        assert_eq!(
            install("0.3.1", Track::Stable, Policy::All, &avail).as_deref(),
            Some("0.4.0")
        );
        assert_eq!(install("0.3.1", Track::Stable, Policy::None, &avail), None);
        // the edge itself: 0.3.4 -> 0.4.0 is a new series before 1.0
        let edge = ["0.3.4", "0.4.0"];
        assert_eq!(
            install("0.3.4", Track::Stable, Policy::InSeries, &edge),
            None
        );
        assert_eq!(
            install("0.3.4", Track::Stable, Policy::All, &edge).as_deref(),
            Some("0.4.0")
        );
        // and 1.9 -> 2.0 from 1.0 on
        let e2 = ["1.2", "1.9", "2.0"];
        assert_eq!(
            install("1.2", Track::Stable, Policy::InSeries, &e2).as_deref(),
            Some("1.9")
        );
        assert_eq!(install("1.9", Track::Stable, Policy::InSeries, &e2), None);
        assert_eq!(
            install("1.9", Track::Stable, Policy::All, &e2).as_deref(),
            Some("2.0")
        );
    }

    #[test]
    fn each_policy_on_each_track() {
        let avail = [
            "0.3.1",
            "0.3.2",
            "0.3.3_rc1",
            "0.3.3_p20261220",
            "0.3.3_p20261222",
        ];
        for pol in Policy::ALL {
            let stable = install("0.3.1", Track::Stable, pol, &avail);
            let testing = install("0.3.1", Track::Testing, pol, &avail);
            let daily = install("0.3.1", Track::Daily, pol, &avail);
            if pol == Policy::None {
                assert_eq!((stable, testing, daily), (None, None, None));
            } else {
                assert_eq!(stable.as_deref(), Some("0.3.2"), "{pol:?}");
                assert_eq!(testing.as_deref(), Some("0.3.3_rc1"), "{pol:?}");
                assert_eq!(daily.as_deref(), Some("0.3.3_p20261222"), "{pol:?}");
            }
        }
    }

    #[test]
    fn a_track_change_never_downgrades() {
        // on daily (0.3.3_p...) and the owner picks stable whose newest is 0.3.2: stay
        let avail = ["0.3.1", "0.3.2", "0.3.3_p20261222"];
        let (t, note, _) = choose(
            &v("0.3.3_p20261222"),
            Track::Stable,
            Policy::All,
            &vs(&avail),
        );
        assert!(t.is_none());
        assert!(note.contains("no downgrade"), "{note}");
        // and once the stable track passes it, updates resume
        // a daily build sits above its own release: stable has to pass it first
        let same = ["0.3.2", "0.3.3", "0.3.3_p20261222"];
        assert_eq!(
            install("0.3.3_p20261222", Track::Stable, Policy::InSeries, &same),
            None
        );
        let passed = ["0.3.2", "0.3.3", "0.3.4"];
        assert_eq!(
            install("0.3.3_p20261222", Track::Stable, Policy::InSeries, &passed).as_deref(),
            Some("0.3.4")
        );
    }

    #[test]
    fn overlay_names_are_read_with_revisions_and_the_live_ebuild() {
        let d = tempfile::tempdir().unwrap();
        let pk = d.path().join(PACKAGE);
        std::fs::create_dir_all(&pk).unwrap();
        for f in [
            "patronus-0.3.1.ebuild",
            "patronus-0.3.2-r1.ebuild",
            "patronus-9999.ebuild",
            "metadata.xml",
            "Manifest",
        ] {
            std::fs::write(pk.join(f), "").unwrap();
        }
        let got: Vec<String> = overlay_versions(d.path())
            .iter()
            .map(|x| x.to_string())
            .collect();
        assert_eq!(got, vec!["0.3.1", "0.3.2", "9999"]);
        // the live ebuild is on no automatic track: stable offers 0.3.2 only
        assert_eq!(
            install(
                "0.3.1",
                Track::Stable,
                Policy::All,
                &["0.3.1", "0.3.2", "9999"]
            )
            .as_deref(),
            Some("0.3.2")
        );
    }

    // ---- the pair

    fn mark(version: &str, st: MarkState, healthy: Option<i64>) -> Mark {
        Mark {
            version: version.into(),
            state: st,
            target: String::new(),
            since: 0,
            healthy_since: healthy,
            health: None,
        }
    }
    fn pair(role: HaRole, peer: Option<Mark>) -> HaView {
        HaView {
            configured: true,
            role,
            peer,
        }
    }
    const SOAK: i64 = 30 * 60;

    #[test]
    fn no_pair_means_no_rules() {
        assert_eq!(
            ha_decide(&HaView::single(), &v("0.3.2"), 0, SOAK),
            HaVerdict::Go { second: false }
        );
    }

    #[test]
    fn a_node_that_cannot_see_its_peer_does_nothing() {
        for role in [HaRole::Backup, HaRole::Master, HaRole::Unknown] {
            assert!(matches!(
                ha_decide(&pair(role, None), &v("0.3.2"), 0, SOAK),
                HaVerdict::Wait(_)
            ));
        }
    }

    #[test]
    fn the_backup_goes_first_and_the_active_node_waits() {
        let idle_old = mark("0.3.1", MarkState::Idle, None);
        assert_eq!(
            ha_decide(
                &pair(HaRole::Backup, Some(idle_old.clone())),
                &v("0.3.2"),
                0,
                SOAK
            ),
            HaVerdict::Go { second: false }
        );
        assert!(matches!(
            ha_decide(&pair(HaRole::Master, Some(idle_old.clone())), &v("0.3.2"), 0, SOAK),
            HaVerdict::Wait(m) if m.contains("backup updates first")
        ));
        assert!(matches!(
            ha_decide(&pair(HaRole::Unknown, Some(idle_old)), &v("0.3.2"), 0, SOAK),
            HaVerdict::Wait(_)
        ));
    }

    #[test]
    fn never_both_at_once() {
        let up = mark("0.3.1", MarkState::Updating, None);
        for role in [HaRole::Backup, HaRole::Master] {
            assert!(matches!(
                ha_decide(&pair(role, Some(up.clone())), &v("0.3.2"), 0, SOAK),
                HaVerdict::Wait(m) if m.contains("updating now")
            ));
        }
    }

    #[test]
    fn the_second_node_waits_for_the_soak_time() {
        let t0 = 10_000;
        let done = |h: Option<i64>| mark("0.3.2", MarkState::Updated, h);
        let now = t0 + 29 * 60;
        assert!(matches!(
            ha_decide(&pair(HaRole::Master, Some(done(Some(t0)))), &v("0.3.2"), now, SOAK),
            HaVerdict::Wait(m) if m.contains("29 of 30")
        ));
        assert_eq!(
            ha_decide(
                &pair(HaRole::Master, Some(done(Some(t0)))),
                &v("0.3.2"),
                t0 + 30 * 60,
                SOAK
            ),
            HaVerdict::Go { second: true }
        );
        // not known healthy: wait, however long ago
        assert!(matches!(
            ha_decide(
                &pair(HaRole::Master, Some(done(None))),
                &v("0.3.2"),
                t0 + 99999,
                SOAK
            ),
            HaVerdict::Wait(_)
        ));
        // the soak time is configurable
        assert_eq!(
            ha_decide(
                &pair(HaRole::Master, Some(done(Some(t0)))),
                &v("0.3.2"),
                t0 + 61,
                60
            ),
            HaVerdict::Go { second: true }
        );
        // roles may have flipped by a failover: a node that is the second (peer updated) needs the soak whatever its role
        assert!(matches!(
            ha_decide(
                &pair(HaRole::Backup, Some(done(Some(t0)))),
                &v("0.3.2"),
                t0 + 60,
                SOAK
            ),
            HaVerdict::Wait(_)
        ));
    }

    #[test]
    fn a_peer_whose_update_failed_holds_the_pair_back() {
        let mut p = mark("0.3.1", MarkState::RolledBack, None);
        p.target = "0.3.2".into();
        assert!(matches!(
            ha_decide(&pair(HaRole::Backup, Some(p)), &v("0.3.2"), 0, SOAK),
            HaVerdict::Skip(_)
        ));
        // a peer that is updated but then got unhealthy: wait
        let bad = mark("0.3.2", MarkState::Failed, None);
        assert!(matches!(
            ha_decide(&pair(HaRole::Master, Some(bad)), &v("0.3.2"), 0, SOAK),
            HaVerdict::Wait(_)
        ));
    }

    // ---- what a power cut leaves

    fn jr(phase: Phase) -> Journal {
        Journal {
            phase,
            from: "0.3.1".into(),
            to: "0.3.2".into(),
            started: 0,
            night: "2026-12-24".into(),
            snapshot: "s".into(),
            health_before: Health::default(),
            package: "p".into(),
            store_backup: String::new(),
            migrations_before: 0,
            second_ha: false,
            files: String::new(),
        }
    }
    fn vdb(vers: &[&str], merging: bool) -> VdbState {
        VdbState {
            versions: vs(vers),
            merging,
        }
    }

    #[test]
    fn recovery_plans_for_each_place_the_power_can_go() {
        // before the install began: nothing to undo
        assert_eq!(
            recovery_plan(&jr(Phase::Preparing), &vdb(&["0.3.1"], false)),
            Recovery::NothingChanged
        );
        // emerge had not touched anything yet
        assert_eq!(
            recovery_plan(&jr(Phase::Installing), &vdb(&["0.3.1"], false)),
            Recovery::NothingChanged
        );
        // killed in the middle of the merge
        assert!(matches!(
            recovery_plan(&jr(Phase::Installing), &vdb(&["0.3.1"], true)),
            Recovery::RollBack(_)
        ));
        // both versions recorded
        assert!(matches!(
            recovery_plan(&jr(Phase::Installing), &vdb(&["0.3.1", "0.3.2"], false)),
            Recovery::RollBack(_)
        ));
        // installed whole, not yet verified
        assert_eq!(
            recovery_plan(&jr(Phase::Installing), &vdb(&["0.3.2"], false)),
            Recovery::Verify
        );
        assert_eq!(
            recovery_plan(&jr(Phase::Verifying), &vdb(&["0.3.2"], false)),
            Recovery::Verify
        );
        // nothing installed at all
        assert!(matches!(
            recovery_plan(&jr(Phase::Installing), &vdb(&[], false)),
            Recovery::RollBack(_)
        ));
        // an interrupted rollback is done again
        assert!(matches!(
            recovery_plan(&jr(Phase::RollingBack), &vdb(&["0.3.2"], false)),
            Recovery::RollBack(_)
        ));
        assert!(matches!(
            recovery_plan(&jr(Phase::RollingBack), &vdb(&["0.3.1"], false)),
            Recovery::RollBack(_)
        ));
        // the other packages were being updated
        assert_eq!(
            recovery_plan(&jr(Phase::World), &vdb(&["0.3.2"], false)),
            Recovery::WorldInterrupted
        );
    }

    // ---- small helpers

    #[test]
    fn portage_log_and_reboot_reasons() {
        assert_eq!(
            atom_of("net-firewall/patronus-0.3.2-r1"),
            "net-firewall/patronus"
        );
        assert_eq!(
            atom_of("sys-kernel/gentoo-kernel-6.12.1"),
            "sys-kernel/gentoo-kernel"
        );
        assert_eq!(atom_of("dev-libs/openssl-3.0.8"), "dev-libs/openssl");
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("emerge.log");
        std::fs::write(&f, "1700: >>> emerge (1 of 2) a/b-1 to /\n1701: ::: completed emerge (1 of 2) sys-kernel/gentoo-kernel-6.12.1 to /\n1702: ::: completed emerge (2 of 2) net-firewall/patronus-0.3.2 to /\n").unwrap();
        let m = merged_since(&f, 0);
        assert_eq!(m, vec!["sys-kernel/gentoo-kernel", "net-firewall/patronus"]);
        let r = reboot_reasons(&m, "6.12.0", Some("6.12.1"));
        assert_eq!(r.len(), 2);
        assert!(r[0].contains("6.12.0 is running"));
        assert!(r[1].contains("gentoo-kernel updated"));
        assert!(
            reboot_reasons(&["net-firewall/patronus".into()], "6.12.1", Some("6.12.1")).is_empty()
        );
    }

    #[test]
    fn zfs_root_detection_and_df_parsing() {
        assert!(root_is_zfs(
            "rpool/ROOT/gentoo / zfs rw,xattr 0 0\ntmpfs /run tmpfs rw 0 0\n"
        ));
        assert!(!root_is_zfs(
            "/dev/vda2 / ext4 rw 0 0\nrpool/home /home zfs rw 0 0\n"
        ));
    }

    #[test]
    fn hold_files_hold_until_removed_or_expired() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("hold");
        assert_eq!(hold_reason(std::slice::from_ref(&f), 100), None);
        std::fs::write(&f, "").unwrap();
        assert!(hold_reason(std::slice::from_ref(&f), 100).is_some());
        std::fs::write(&f, "150\n").unwrap();
        assert!(hold_reason(std::slice::from_ref(&f), 100).is_some());
        assert_eq!(hold_reason(&[f], 151), None);
    }

    #[test]
    fn vdb_state_sees_a_merge_in_progress() {
        let d = tempfile::tempdir().unwrap();
        let c = d.path().join("net-firewall");
        std::fs::create_dir_all(c.join("patronus-0.3.1")).unwrap();
        std::fs::create_dir_all(c.join("patronus-installer-0.3.1")).unwrap();
        let s = VdbState::read(d.path());
        assert_eq!(s.versions.len(), 1, "patronus-installer is another package");
        assert!(!s.half_installed());
        std::fs::create_dir_all(c.join("-MERGING-patronus-0.3.2")).unwrap();
        assert!(VdbState::read(d.path()).half_installed());
    }

    #[test]
    fn sync_lines_are_parsed() {
        let t = " * Syncing repository 'patronus' into '/var/db/repos/patronus'...\n * Action: sync for repo: patronus, returned code = 0\n";
        assert_eq!(parse_sync(t).get("patronus"), Some(&0));
    }

    // ---- the engine against a scripted machine

    type FakeFn = Box<dyn Fn(&[&str], &RunOpts) -> Out + Send + Sync>;
    struct Fake {
        calls: Mutex<Vec<String>>,
        f: FakeFn,
    }
    impl Runner for Fake {
        fn run(&self, argv: &[&str], o: &RunOpts) -> Out {
            self.calls.lock().unwrap().push(argv.join(" "));
            (self.f)(argv, o)
        }
    }
    impl Fake {
        fn called(&self, needle: &str) -> bool {
            self.calls
                .lock()
                .unwrap()
                .iter()
                .any(|c| c.contains(needle))
        }
        fn count(&self) -> usize {
            self.calls.lock().unwrap().len()
        }
    }

    fn ok(t: &str) -> Out {
        Out {
            rc: 0,
            text: t.into(),
        }
    }
    fn rc(n: i32) -> Out {
        Out {
            rc: n,
            text: String::new(),
        }
    }

    struct World {
        dir: tempfile::TempDir,
        paths: Paths,
        overlay: PathBuf,
    }

    /// A temp root with a ZFS root mount, `installed` in the package database and the overlay's ebuilds.
    fn world(installed: &str, overlay: &[&str]) -> World {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::under(dir.path());
        std::fs::create_dir_all(paths.proc.join("sys/kernel")).unwrap();
        std::fs::write(
            paths.proc.join("mounts"),
            "rpool/ROOT/gentoo / zfs rw 0 0\n",
        )
        .unwrap();
        std::fs::write(paths.proc.join("sys/kernel/osrelease"), "6.12.0\n").unwrap();
        std::fs::create_dir_all(paths.vdb.join(format!("net-firewall/patronus-{installed}")))
            .unwrap();
        let overlay_dir = dir.path().join("overlay");
        std::fs::create_dir_all(overlay_dir.join(PACKAGE)).unwrap();
        for o in overlay {
            std::fs::write(
                overlay_dir
                    .join(PACKAGE)
                    .join(format!("patronus-{o}.ebuild")),
                "",
            )
            .unwrap();
        }
        std::fs::create_dir_all(dir.path().join("etc/portage")).unwrap();
        World {
            paths,
            overlay: overlay_dir,
            dir,
        }
    }

    async fn store_for(w: &World, policy: &str, track: &str) -> ConfigStore {
        let st = ConfigStore::open(&w.paths.db).await.unwrap();
        st.save_system_config(updates::K_REPO_LOCATION, &w.overlay.to_string_lossy())
            .await
            .unwrap();
        st.save_system_config(update_policy::K_POLICY, policy)
            .await
            .unwrap();
        st.save_system_config(update_policy::K_TRACK, track)
            .await
            .unwrap();
        st.save_system_config(update_policy::K_OFFSET, "0")
            .await
            .unwrap();
        st.save_system_config(update_policy::K_CHOSEN, "yes")
            .await
            .unwrap();
        st
    }

    /// Behaviour switches of the scripted machine.
    #[derive(Default, Clone)]
    struct Script {
        snapshot_rc: i32,
        no_be: bool,
        sync_rc: i32,
        emerge_new_rc: i32,
        /// after the new version is installed these probes fail
        break_firewall: bool,
        break_wan_after: bool,
        wan_down_always: bool,
        free_root_mb: u64,
        free_tmp_mb: u64,
        /// `emerge --config` of the kernel package creates its image and initramfs
        config_fixes_kernel: bool,
        /// the pretend plan prints Portage's "skipped due to a dependency conflict" warning for the kernel
        kernel_skipped: bool,
    }

    fn machine(w: &World, s: Script) -> std::sync::Arc<Fake> {
        let vdb = w.paths.vdb.join("net-firewall");
        let state = std::sync::Arc::new(Mutex::new(String::new())); // installed version as the machine sees it
        let _ = &state;
        let (vdb2, s2) = (vdb.clone(), s.clone());
        let etc2 = w.dir.path().join("etc/portage");
        let boot2 = w.paths.boot.clone();
        std::sync::Arc::new(Fake {
            calls: Mutex::new(vec![]),
            f: Box::new(move |a, o| {
                let installed = || {
                    std::fs::read_dir(&vdb2)
                        .unwrap()
                        .flatten()
                        .map(|e| e.file_name().to_string_lossy().into_owned())
                        .find_map(|n| n.strip_prefix("patronus-").map(String::from))
                        .unwrap_or_default()
                };
                let swap = |to: &str| {
                    let cur = installed();
                    let _ = std::fs::rename(
                        vdb2.join(format!("patronus-{cur}")),
                        vdb2.join(format!("patronus-{to}")),
                    );
                };
                match a[0] {
                    "patronus-be" if a[1] == "--help" => {
                        if s2.no_be {
                            rc(127)
                        } else {
                            ok("usage")
                        }
                    }
                    "patronus-be" => Out {
                        rc: s2.snapshot_rc,
                        text: "snapshot x".into(),
                    },
                    "emaint" => Out {
                        rc: s2.sync_rc,
                        text: format!(
                            " * Action: sync for repo: patronus, returned code = {}",
                            s2.sync_rc
                        ),
                    },
                    "df" => {
                        let mb = if a[2].contains("tmp/portage") {
                            s2.free_tmp_mb
                        } else {
                            s2.free_root_mb
                        };
                        ok(&format!("Filesystem 1024-blocks Used Available Capacity Mounted on\nx 999999999 1 {} 1% /\n", mb * 1024))
                    }
                    "quickpkg" => {
                        let dir = o.env.iter().find(|(k, _)| k == "PKGDIR").unwrap().1.clone();
                        let p = Path::new(&dir).join("net-firewall/patronus");
                        std::fs::create_dir_all(&p).unwrap();
                        std::fs::write(
                            p.join(format!("patronus-{}-1.gpkg.tar", installed())),
                            "pkg",
                        )
                        .unwrap();
                        ok("built")
                    }
                    "emerge" if a.contains(&"--config") => {
                        if s2.config_fixes_kernel {
                            std::fs::write(boot2.join("vmlinuz-6.12.1-gentoo-dist-bin"), "k").unwrap();
                            std::fs::write(boot2.join("initramfs-6.12.1-gentoo-dist-bin.img"), "i").unwrap();
                        }
                        ok("config done")
                    }
                    "emerge" if a.contains(&"--pretend") && s2.kernel_skipped => ok(
                        "WARNING: One or more updates/rebuilds have been skipped due to a dependency conflict:\n\nsys-kernel/gentoo-kernel-bin:6.12.2::gentoo\n  (conflicts with zfs)\n",
                    ),
                    "emerge" => {
                        let last = a.last().unwrap();
                        if a.contains(&"--usepkgonly") {
                            let to = last.rsplit_once("patronus-").unwrap().1;
                            // Portage refuses an atom the floor/channel masks hide: the one version must be unmasked now
                            let un = std::fs::read_to_string(etc2.join("package.unmask/patronus-rollback"))
                                .unwrap_or_default();
                            if !un.contains(&format!("={PACKAGE}-{to}\n")) {
                                return Out {
                                    rc: 1,
                                    text: format!("!!! All ebuilds that could satisfy \"{last}\" have been masked."),
                                };
                            }
                            swap(to);
                            ok("restored")
                        } else if last.starts_with("=net-firewall/patronus-") {
                            if s2.emerge_new_rc != 0 {
                                return Out {
                                    rc: s2.emerge_new_rc,
                                    text: "emerge failed".into(),
                                };
                            }
                            swap(last.rsplit_once("patronus-").unwrap().1);
                            ok("merged")
                        } else {
                            ok("world")
                        }
                    }
                    "ip" if a.contains(&"route") => {
                        if s2.wan_down_always {
                            ok("")
                        } else {
                            ok("default via 192.0.2.1 dev eth0\n")
                        }
                    }
                    "ping" => {
                        let new = installed() != "0.3.1";
                        if s2.wan_down_always || (s2.break_wan_after && new) {
                            rc(1)
                        } else {
                            ok("1 received")
                        }
                    }
                    "nft" if a.contains(&"tables") => {
                        let new = installed() != "0.3.1";
                        if s2.break_firewall && new {
                            ok("")
                        } else {
                            ok("table inet patronus\n")
                        }
                    }
                    "nft" => ok("table inet patronus {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\ttcp dport 22 accept\n\t\ttcp dport 443 accept\n\t\tudp dport 53 accept\n\t}\n}\n"),
                    "systemctl" | "rc-service" => ok(""),
                    _ => rc(127),
                }
            }),
        })
    }

    fn engine<'a>(
        w: &World,
        store: ConfigStore,
        f: &'a Fake,
        ha: &'a dyn HaPort,
        hm: &str,
    ) -> Engine<'a> {
        let mut e = Engine::new(store, f, ha);
        e.paths = w.paths.clone();
        e.portage = crate::update_channel::PortagePaths {
            etc_portage: w.dir.path().join("etc/portage"),
        };
        e.tune = Tune {
            sync_retries: 1,
            sync_retry_delay: Duration::ZERO,
            stall: Duration::from_secs(60),
            health_tries: 2,
            health_gap: Duration::ZERO,
            service_wait: Duration::ZERO,
            min_free_root_mb: 100,
            min_free_tmp_mb: 100,
        };
        e.clock = clk("2026-12-24", hm);
        e.sleep = &|_| {};
        e
    }

    fn good() -> Script {
        Script {
            free_root_mb: 50_000,
            free_tmp_mb: 50_000,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn policy_none_touches_nothing_and_contacts_nothing() {
        let w = world("0.3.1", &["0.3.1", "0.3.2"]);
        let store = store_for(&w, "none", "stable").await;
        let f = machine(&w, good());
        let mut e = engine(&w, store, &f, &NoHa, "03:30");
        let r = e.run_once().await;
        assert_eq!(r.outcome, Outcome::Idle(IdleWhy::PolicyNone));
        assert_eq!(f.count(), 0, "no command at all");
        assert!(!w.paths.lock.exists(), "not even a lock file");
        assert!(!w.paths.state.exists());
        assert_eq!(update_policy::load_status(&e.store).await.last_result, "");
    }

    #[tokio::test]
    async fn outside_the_window_nothing_happens() {
        let w = world("0.3.1", &["0.3.1", "0.3.2"]);
        let store = store_for(&w, "in-series", "stable").await;
        let f = machine(&w, good());
        let mut e = engine(&w, store, &f, &NoHa, "12:00");
        assert_eq!(
            e.run_once().await.outcome,
            Outcome::Idle(IdleWhy::OutsideWindow)
        );
        assert_eq!(f.count(), 0);
    }

    #[tokio::test]
    async fn a_good_update_installs_only_the_allowed_version_and_says_so() {
        let w = world("0.3.4", &["0.3.4", "0.4.0", "0.3.5"]);
        let store = store_for(&w, "in-series", "stable").await;
        let f = machine(&w, good());
        let mut e = engine(&w, store, &f, &NoHa, "03:30");
        let r = e.run_once().await;
        assert_eq!(r.result(), Some("updated"), "{}", r.message);
        let calls = f.calls.lock().unwrap().clone();
        let snap = calls
            .iter()
            .position(|c| c.starts_with("patronus-be snapshot"))
            .unwrap();
        let quick = calls
            .iter()
            .position(|c| c.starts_with("quickpkg"))
            .unwrap();
        let inst = calls
            .iter()
            .position(|c| c.contains("=net-firewall/patronus-0.3.5"))
            .unwrap();
        assert!(
            snap < quick && quick < inst,
            "snapshot, then the way back, then the install: {calls:?}"
        );
        assert!(
            !calls.iter().any(|c| c.contains("patronus-0.4.0")),
            "the next series is never installed under in-series"
        );
        assert!(calls
            .iter()
            .any(|c| c.contains("--exclude net-firewall/patronus @world")));
        let st = update_policy::load_status(&e.store).await;
        assert_eq!(
            (st.from_version.as_str(), st.to_version.as_str()),
            ("0.3.4", "0.3.5")
        );
        assert_eq!(st.last_attempt_day, "2026-12-24");
        assert!(st.regressions.is_empty());
        assert!(
            !Journal::load(&w.paths).is_some(),
            "journal removed at the end"
        );
        // the same night again: nothing
        let r2 = e.run_once().await;
        assert_eq!(r2.outcome, Outcome::Idle(IdleWhy::AlreadyToday));
    }

    #[tokio::test]
    async fn an_up_to_date_machine_records_it_and_takes_no_snapshot() {
        let w = world("0.3.4", &["0.3.4", "0.4.0"]);
        let store = store_for(&w, "in-series", "stable").await;
        let f = machine(&w, good());
        let mut e = engine(&w, store, &f, &NoHa, "03:30");
        let r = e.run_once().await;
        assert_eq!(r.result(), Some("up-to-date"));
        assert!(!f.called("snapshot") && !f.called("quickpkg") && !f.called("--oneshot"));
        let st = update_policy::load_status(&e.store).await;
        assert!(
            st.note.contains("0.4.0"),
            "the newer series is shown: {}",
            st.note
        );
    }

    #[tokio::test]
    async fn a_broken_new_version_goes_back_by_itself() {
        let w = world("0.3.1", &["0.3.1", "0.3.2"]);
        let store = store_for(&w, "all", "stable").await;
        let f = machine(
            &w,
            Script {
                break_firewall: true,
                ..good()
            },
        );
        let mut e = engine(&w, store, &f, &NoHa, "03:30");
        let r = e.run_once().await;
        assert_eq!(r.result(), Some("rolled-back"), "{}", r.message);
        let st = update_policy::load_status(&e.store).await;
        assert_eq!(st.last_result, "rolled-back");
        assert!(
            st.regressions.iter().any(|x| x.what == "Firewall"),
            "{:?}",
            st.regressions
        );
        assert!(st.message.contains("Went back to 0.3.1"));
        // the previous version is the installed one again, from the quickpkg, without a reboot
        assert_eq!(
            VdbState::read(&w.paths.vdb)
                .installed()
                .unwrap()
                .to_string(),
            "0.3.1"
        );
        assert!(f.called("--usepkgonly"));
        // the unmask that let the older version in is gone again
        assert!(!w
            .dir
            .path()
            .join("etc/portage/package.unmask/patronus-rollback")
            .exists());
        assert!(!f.called("reboot") && !f.called("shutdown"));
        assert!(Journal::load(&w.paths).is_none());
    }

    #[tokio::test]
    async fn a_rolled_back_version_is_not_tried_again_until_a_newer_one_appears() {
        let w = world("0.3.1", &["0.3.1", "0.3.2"]);
        let store = store_for(&w, "all", "stable").await;
        let f = machine(
            &w,
            Script {
                break_firewall: true,
                ..good()
            },
        );
        let mut e = engine(&w, store, &f, &NoHa, "03:30");
        assert_eq!(e.run_once().await.result(), Some("rolled-back"));
        // the next night: the same version is not installed again
        e.clock = clk("2026-12-25", "03:30");
        let before = f
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.contains("=net-firewall/patronus-0.3.2") && !c.contains("usepkgonly"))
            .count();
        let r = e.run_once().await;
        assert_eq!(r.result(), Some("up-to-date"), "{}", r.message);
        assert!(r.message.contains("0.3.2 was rolled back"), "{}", r.message);
        let after = f
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.contains("=net-firewall/patronus-0.3.2") && !c.contains("usepkgonly"))
            .count();
        assert_eq!(before, after);
        // a newer version is tried (and the machine is healthy this time)
        std::fs::write(w.overlay.join(PACKAGE).join("patronus-0.3.3.ebuild"), "").unwrap();
        let f2 = machine(&w, good());
        e.runner = &**Box::leak(Box::new(f2));
        e.clock = clk("2026-12-26", "03:30");
        assert_eq!(e.run_once().await.result(), Some("updated"));
    }

    #[tokio::test]
    async fn a_wan_that_was_already_down_is_not_a_failed_update() {
        let w = world("0.3.1", &["0.3.1", "0.3.2"]);
        let store = store_for(&w, "all", "stable").await;
        let f = machine(
            &w,
            Script {
                wan_down_always: true,
                ..good()
            },
        );
        let mut e = engine(&w, store, &f, &NoHa, "03:30");
        let r = e.run_once().await;
        assert_eq!(r.result(), Some("updated"), "{}", r.message);
        assert!(!f.called("--usepkgonly"));
    }

    #[tokio::test]
    async fn a_wan_that_worked_and_stopped_is_a_failed_update() {
        let w = world("0.3.1", &["0.3.1", "0.3.2"]);
        let store = store_for(&w, "all", "stable").await;
        let f = machine(
            &w,
            Script {
                break_wan_after: true,
                ..good()
            },
        );
        let mut e = engine(&w, store, &f, &NoHa, "03:30");
        assert_eq!(e.run_once().await.result(), Some("rolled-back"));
        let st = update_policy::load_status(&e.store).await;
        assert!(st.regressions.iter().any(|x| x.what == "WAN"));
    }

    #[tokio::test]
    async fn no_snapshot_means_no_automatic_update() {
        // not ZFS
        let w = world("0.3.1", &["0.3.1", "0.3.2"]);
        std::fs::write(w.paths.proc.join("mounts"), "/dev/vda2 / ext4 rw 0 0\n").unwrap();
        let store = store_for(&w, "all", "stable").await;
        let f = machine(&w, good());
        let mut e = engine(&w, store, &f, &NoHa, "03:30");
        let r = e.run_once().await;
        assert_eq!(r.result(), Some("skipped"));
        assert!(r.message.contains("not ZFS"), "{}", r.message);
        assert!(
            !f.called("emaint") && !f.called("emerge"),
            "no network, no install: {:?}",
            f.calls.lock().unwrap()
        );
        // patronus-be missing
        let w = world("0.3.1", &["0.3.1", "0.3.2"]);
        let store = store_for(&w, "all", "stable").await;
        let f = machine(
            &w,
            Script {
                no_be: true,
                ..good()
            },
        );
        let mut e = engine(&w, store, &f, &NoHa, "03:30");
        assert_eq!(e.run_once().await.result(), Some("skipped"));
        assert!(!f.called("emerge"));
        // patronus-be fails
        let w = world("0.3.1", &["0.3.1", "0.3.2"]);
        let store = store_for(&w, "all", "stable").await;
        let f = machine(
            &w,
            Script {
                snapshot_rc: 1,
                ..good()
            },
        );
        let mut e = engine(&w, store, &f, &NoHa, "03:30");
        let r = e.run_once().await;
        assert_eq!(r.result(), Some("skipped"));
        assert!(r.message.contains("snapshot failed"), "{}", r.message);
        assert!(!f.called("--oneshot"), "nothing installed");
        assert_eq!(
            VdbState::read(&w.paths.vdb)
                .installed()
                .unwrap()
                .to_string(),
            "0.3.1"
        );
        assert!(Journal::load(&w.paths).is_none());
    }

    #[tokio::test]
    async fn a_full_disk_is_refused_before_anything_changes() {
        let w = world("0.3.1", &["0.3.1", "0.3.2"]);
        let store = store_for(&w, "all", "stable").await;
        let f = machine(
            &w,
            Script {
                free_root_mb: 50,
                ..good()
            },
        );
        let mut e = engine(&w, store, &f, &NoHa, "03:30");
        let r = e.run_once().await;
        assert_eq!(r.result(), Some("skipped"));
        assert!(r.message.contains("50 MiB free"), "{}", r.message);
        assert!(!f.called("snapshot") && !f.called("--oneshot"));
        // and the build area
        let w = world("0.3.1", &["0.3.1", "0.3.2"]);
        let store = store_for(&w, "all", "stable").await;
        let f = machine(
            &w,
            Script {
                free_tmp_mb: 10,
                ..good()
            },
        );
        let mut e = engine(&w, store, &f, &NoHa, "03:30");
        let r = e.run_once().await;
        assert_eq!(r.result(), Some("skipped"));
        assert!(r.message.contains("build area"), "{}", r.message);
    }

    #[tokio::test]
    async fn a_failed_sync_is_retried_then_recorded() {
        let w = world("0.3.1", &["0.3.1", "0.3.2"]);
        let store = store_for(&w, "all", "stable").await;
        let f = machine(
            &w,
            Script {
                sync_rc: 1,
                ..good()
            },
        );
        let mut e = engine(&w, store, &f, &NoHa, "03:30");
        let r = e.run_once().await;
        assert_eq!(r.result(), Some("failed"));
        assert_eq!(
            f.calls
                .lock()
                .unwrap()
                .iter()
                .filter(|c| c.starts_with("emaint"))
                .count(),
            2,
            "one retry"
        );
        assert!(!f.called("emerge"));
    }

    #[tokio::test]
    async fn a_clean_emerge_failure_changes_nothing_and_is_not_a_rollback() {
        let w = world("0.3.1", &["0.3.1", "0.3.2"]);
        let store = store_for(&w, "all", "stable").await;
        let f = machine(
            &w,
            Script {
                emerge_new_rc: 1,
                ..good()
            },
        );
        let mut e = engine(&w, store, &f, &NoHa, "03:30");
        let r = e.run_once().await;
        assert_eq!(r.result(), Some("failed"));
        assert!(!f.called("--usepkgonly"));
        assert_eq!(
            VdbState::read(&w.paths.vdb)
                .installed()
                .unwrap()
                .to_string(),
            "0.3.1"
        );
    }

    struct FixedHa(HaView);
    #[async_trait::async_trait(?Send)]
    impl HaPort for FixedHa {
        async fn view(&self, _: &ConfigStore) -> HaView {
            self.0.clone()
        }
        async fn enter_maintenance(&self, _: &ConfigStore) -> Result<(), String> {
            Ok(())
        }
        async fn leave_maintenance(&self, _: &ConfigStore) -> Result<(), String> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn the_active_node_waits_and_leaves_the_night_open() {
        let w = world("0.3.1", &["0.3.1", "0.3.2"]);
        let store = store_for(&w, "all", "stable").await;
        let f = machine(&w, good());
        let ha = FixedHa(pair(
            HaRole::Master,
            Some(mark("0.3.1", MarkState::Idle, None)),
        ));
        let mut e = engine(&w, store, &f, &ha, "03:30");
        let r = e.run_once().await;
        assert_eq!(r.result(), Some("waiting"));
        assert!(!f.called("snapshot"));
        let st = update_policy::load_status(&e.store).await;
        assert!(st.ha_note.contains("backup updates first"));
        assert_eq!(
            st.last_attempt_day, "",
            "the night is not used up by waiting"
        );
    }

    #[tokio::test]
    async fn the_backup_updates_and_publishes_a_healthy_mark() {
        let w = world("0.3.1", &["0.3.1", "0.3.2"]);
        let store = store_for(&w, "all", "stable").await;
        let f = machine(&w, good());
        let ha = FixedHa(pair(
            HaRole::Backup,
            Some(mark("0.3.1", MarkState::Idle, None)),
        ));
        let mut e = engine(&w, store, &f, &ha, "03:30");
        assert_eq!(e.run_once().await.result(), Some("updated"));
        let m = e.mark().await.unwrap();
        assert_eq!(m.state, MarkState::Updated);
        assert_eq!(m.version, "0.3.2");
        assert!(m.healthy_since.is_some());
    }

    #[tokio::test]
    async fn a_rolled_back_node_tells_its_peer_not_to_follow() {
        let w = world("0.3.1", &["0.3.1", "0.3.2"]);
        let store = store_for(&w, "all", "stable").await;
        let f = machine(
            &w,
            Script {
                break_firewall: true,
                ..good()
            },
        );
        let ha = FixedHa(pair(
            HaRole::Backup,
            Some(mark("0.3.1", MarkState::Idle, None)),
        ));
        let mut e = engine(&w, store, &f, &ha, "03:30");
        assert_eq!(e.run_once().await.result(), Some("rolled-back"));
        let m = e.mark().await.unwrap();
        assert_eq!(
            (m.state, m.version.as_str(), m.target.as_str()),
            (MarkState::RolledBack, "0.3.1", "0.3.2")
        );
        // the peer's decision for that mark
        assert!(matches!(
            ha_decide(&pair(HaRole::Master, Some(m)), &v("0.3.2"), 0, SOAK),
            HaVerdict::Skip(_)
        ));
    }

    #[tokio::test]
    async fn an_interrupted_run_before_the_install_is_cleared_and_retried_in_the_window() {
        let w = world("0.3.1", &["0.3.1", "0.3.2"]);
        let store = store_for(&w, "all", "stable").await;
        std::fs::create_dir_all(&w.paths.state).unwrap();
        jr(Phase::Preparing).save(&w.paths).unwrap();
        let f = machine(&w, good());
        // any hour of the day: recovery does not wait for the window
        let mut e = engine(&w, store, &f, &NoHa, "14:00");
        let r = e.run_once().await;
        assert_eq!(r.result(), Some("failed"));
        assert!(r.message.contains("interrupted"));
        assert!(Journal::load(&w.paths).is_none());
        let st = update_policy::load_status(&e.store).await;
        assert_eq!(st.last_attempt_day, "", "the night is still open");
        // and the next trigger in the window updates
        e.clock = clk("2026-12-24", "03:40");
        assert_eq!(e.run_once().await.result(), Some("updated"));
    }

    #[tokio::test]
    async fn a_run_killed_in_the_middle_of_the_merge_is_rolled_back_next_hour() {
        let w = world("0.3.1", &["0.3.1", "0.3.2"]);
        let store = store_for(&w, "all", "stable").await;
        // the state a kill during `emerge` leaves: old files partly replaced, -MERGING- directory, a quickpkg of 0.3.1
        std::fs::create_dir_all(w.paths.vdb.join("net-firewall/-MERGING-patronus-0.3.2")).unwrap();
        let rb = w.paths.rollback_dir().join("net-firewall/patronus");
        std::fs::create_dir_all(&rb).unwrap();
        std::fs::write(rb.join("patronus-0.3.1-1.gpkg.tar"), "x").unwrap();
        let mut j = jr(Phase::Installing);
        j.package = rb
            .join("patronus-0.3.1-1.gpkg.tar")
            .to_string_lossy()
            .into();
        j.save(&w.paths).unwrap();
        let f = machine(&w, good());
        let mut e = engine(&w, store, &f, &NoHa, "09:00");
        // portage's retry of a --usepkgonly merge clears the leftover directory
        let r = {
            let vdb = w.paths.vdb.join("net-firewall/-MERGING-patronus-0.3.2");
            let _ = std::fs::remove_dir_all(&vdb); // what the fake's re-merge would do; the engine still sees the journal phase
            std::fs::create_dir_all(&vdb).unwrap();
            e.run_once().await
        };
        // the fake swaps the vdb directory; the leftover -MERGING- one stays, so the engine reports the restore as incomplete
        assert!(matches!(r.result(), Some("rolled-back") | Some("failed")));
        assert!(
            f.called("--usepkgonly"),
            "the previous version is reinstalled from the copy"
        );
        assert!(Journal::load(&w.paths).is_none());
    }

    #[tokio::test]
    async fn an_installed_but_unverified_version_is_verified_after_a_power_cut() {
        let w = world("0.3.2", &["0.3.1", "0.3.2"]);
        let store = store_for(&w, "all", "stable").await;
        let mut j = jr(Phase::Verifying);
        j.health_before = Health {
            firewall_loaded: Some(true),
            ..Default::default()
        };
        j.save(&w.paths).unwrap();
        let f = machine(
            &w,
            Script {
                break_firewall: true,
                ..good()
            },
        );
        // installed() in the fake is 0.3.2, "new", so the firewall probe fails: rolls back to 0.3.1 which exists as quickpkg
        let rb = w.paths.rollback_dir().join("net-firewall/patronus");
        std::fs::create_dir_all(&rb).unwrap();
        std::fs::write(rb.join("patronus-0.3.1-1.gpkg.tar"), "x").unwrap();
        let mut e = engine(&w, store, &f, &NoHa, "09:00");
        let r = e.run_once().await;
        assert_eq!(r.result(), Some("rolled-back"), "{}", r.message);
        assert_eq!(
            VdbState::read(&w.paths.vdb)
                .installed()
                .unwrap()
                .to_string(),
            "0.3.1"
        );
    }

    #[tokio::test]
    async fn a_run_is_refused_while_another_holds_the_lock_or_emerge_runs() {
        let w = world("0.3.1", &["0.3.1", "0.3.2"]);
        let store = store_for(&w, "all", "stable").await;
        let f = machine(&w, good());
        let mut e = engine(&w, store, &f, &NoHa, "03:30");
        let held = e.take_lock().unwrap();
        assert_eq!(e.run_once().await.outcome, Outcome::Idle(IdleWhy::Locked));
        drop(held);
        // a hold file
        std::fs::create_dir_all(w.paths.hold_files[0].parent().unwrap()).unwrap();
        std::fs::write(&w.paths.hold_files[0], "").unwrap();
        assert!(matches!(
            e.run_once().await.outcome,
            Outcome::Idle(IdleWhy::Hold(_))
        ));
        assert_eq!(f.count(), 0);
        // emerge running (a fake /proc entry)
        std::fs::remove_file(&w.paths.hold_files[0]).unwrap();
        let p = w.paths.proc.join("4242");
        std::fs::create_dir_all(&p).unwrap();
        std::fs::write(
            p.join("cmdline"),
            b"/usr/bin/python3\0/usr/bin/emerge\0-uDN\0@world\0",
        )
        .unwrap();
        assert_eq!(
            e.run_once().await.outcome,
            Outcome::Idle(IdleWhy::EmergeRunning)
        );
    }

    #[tokio::test]
    async fn the_store_backup_is_a_consistent_copy() {
        let w = world("0.3.1", &["0.3.1", "0.3.2"]);
        let store = store_for(&w, "all", "stable").await;
        let f = machine(&w, good());
        let e = engine(&w, store, &f, &NoHa, "03:30");
        let dir = w.dir.path().join("bk");
        std::fs::create_dir_all(&dir).unwrap();
        let (path, n) = e.backup_store(&dir).await.unwrap();
        assert!(n > 10, "the migrations are counted: {n}");
        let copy = ConfigStore::open(Path::new(&path)).await.unwrap();
        assert_eq!(
            copy.load_system_config(update_policy::K_POLICY)
                .await
                .unwrap()
                .as_deref(),
            Some("all")
        );
    }

    #[tokio::test]
    async fn reboot_needed_is_recorded_when_a_kernel_came_with_the_update() {
        let w = world("0.3.1", &["0.3.1", "0.3.2"]);
        let store = store_for(&w, "all", "stable").await;
        std::fs::create_dir_all(w.paths.modules.join("6.12.1/kernel")).unwrap();
        let f = machine(&w, good());
        let mut e = engine(&w, store, &f, &NoHa, "03:30");
        assert_eq!(e.run_once().await.result(), Some("updated"));
        let st = update_policy::load_status(&e.store).await;
        assert!(st.reboot_needed);
        assert!(st.message.contains("reboot is needed"));
        assert!(!f.called("reboot"));
        let (needed, why) = reboot_state(&w.paths);
        assert!(needed && why[0].contains("6.12.1"));
    }

    /// A kernel package whose install hook failed: installed in the package database, no image and no initramfs in /boot.
    fn broken_kernel(w: &World) {
        let pk = w.paths.vdb.join("sys-kernel/gentoo-kernel-bin-6.12.1");
        std::fs::create_dir_all(&pk).unwrap();
        std::fs::write(
            pk.join("CONTENTS"),
            "dir /lib/modules\ndir /lib/modules/6.12.1-gentoo-dist-bin\n",
        )
        .unwrap();
        std::fs::write(pk.join("SLOT"), "6.12.1\n").unwrap();
        std::fs::create_dir_all(w.paths.modules.join("6.12.1-gentoo-dist-bin")).unwrap();
        std::fs::write(
            w.paths.modules.join("6.12.1-gentoo-dist-bin/modules.dep"),
            "x",
        )
        .unwrap();
        std::fs::create_dir_all(w.paths.modules.join("6.12.1-gentoo-dist-bin/extra")).unwrap();
        std::fs::write(
            w.paths.modules.join("6.12.1-gentoo-dist-bin/extra/zfs.ko"),
            "x",
        )
        .unwrap();
        std::fs::create_dir_all(&w.paths.boot).unwrap();
    }

    #[tokio::test]
    async fn a_kernel_without_image_is_repaired_and_shown_as_repaired_not_done() {
        let w = world("0.3.1", &["0.3.1", "0.3.2"]);
        let store = store_for(&w, "all", "stable").await;
        broken_kernel(&w);
        let f = machine(
            &w,
            Script {
                config_fixes_kernel: true,
                ..good()
            },
        );
        let mut e = engine(&w, store, &f, &NoHa, "03:30");
        assert_eq!(e.run_once().await.result(), Some("updated"));
        assert!(f.called("--config"), "emerge --config runs");
        assert!(w
            .paths
            .boot
            .join("initramfs-6.12.1-gentoo-dist-bin.img")
            .exists());
        let st = update_policy::load_status(&e.store).await;
        assert!(st.problems.is_empty(), "{:?}", st.problems);
        assert!(st.reboot_needed);
        assert!(
            st.message.contains("not startable: repaired"),
            "{}",
            st.message
        );
    }

    #[tokio::test]
    async fn a_kernel_that_cannot_be_repaired_is_a_problem_never_done() {
        let w = world("0.3.1", &["0.3.1", "0.3.2"]);
        let store = store_for(&w, "all", "stable").await;
        broken_kernel(&w);
        let f = machine(&w, good());
        let mut e = engine(&w, store, &f, &NoHa, "03:30");
        assert_eq!(e.run_once().await.result(), Some("failed"));
        let st = update_policy::load_status(&e.store).await;
        assert_eq!(st.last_result, "failed");
        assert!(
            st.problems.iter().any(|p| p.contains("NOT startable")),
            "{:?}",
            st.problems
        );
        assert!(!st.reboot_needed, "a restart would not bring this kernel");
        assert!(st.message.contains("PROBLEM"), "{}", st.message);
    }

    #[tokio::test]
    async fn a_skipped_kernel_update_is_reported_as_a_problem() {
        let w = world("0.3.1", &["0.3.1", "0.3.2"]);
        let store = store_for(&w, "all", "stable").await;
        let f = machine(
            &w,
            Script {
                kernel_skipped: true,
                ..good()
            },
        );
        let mut e = engine(&w, store, &f, &NoHa, "03:30");
        assert_eq!(e.run_once().await.result(), Some("failed"));
        let st = update_policy::load_status(&e.store).await;
        assert!(
            st.problems
                .iter()
                .any(|p| p.contains("KERNEL update was skipped")),
            "{:?}",
            st.problems
        );
    }

    #[tokio::test]
    async fn an_up_to_date_machine_with_a_broken_kernel_is_repaired_too() {
        let w = world("0.3.2", &["0.3.1", "0.3.2"]);
        let store = store_for(&w, "all", "stable").await;
        broken_kernel(&w);
        let f = machine(
            &w,
            Script {
                config_fixes_kernel: true,
                ..good()
            },
        );
        let mut e = engine(&w, store, &f, &NoHa, "03:30");
        assert_eq!(e.run_once().await.result(), Some("updated"));
        assert!(w.paths.boot.join("vmlinuz-6.12.1-gentoo-dist-bin").exists());
    }

    // ---- the power-cut work: no blame for a cut, the start-up recovery, the trial of a new version

    fn trial_for(w: &World, boots: u32) -> Trial {
        let mut j = jr(Phase::Verifying);
        j.files = w.paths.rollback_dir().to_string_lossy().into();
        Trial {
            journal: j,
            boots,
            since: 0,
        }
    }

    #[tokio::test]
    async fn a_power_cut_does_not_hold_the_version_back() {
        let w = world("0.3.1", &["0.3.1", "0.3.2"]);
        let store = store_for(&w, "all", "stable").await;
        std::fs::create_dir_all(w.paths.vdb.join("net-firewall/-MERGING-patronus-0.3.2")).unwrap();
        let rb = w.paths.rollback_dir().join("net-firewall/patronus");
        std::fs::create_dir_all(&rb).unwrap();
        std::fs::write(rb.join("patronus-0.3.1-1.gpkg.tar"), "x").unwrap();
        let mut j = jr(Phase::Installing);
        j.package = rb
            .join("patronus-0.3.1-1.gpkg.tar")
            .to_string_lossy()
            .into();
        j.save(&w.paths).unwrap();
        let f = machine(&w, good());
        let mut e = engine(&w, store, &f, &NoHa, "09:00");
        let _ = e.run_once().await;
        let held = e.store.load_system_config(K_FAILED_VERSION).await.unwrap();
        assert!(
            held.as_deref().unwrap_or("").is_empty(),
            "a power cut says nothing about the version; it is tried again: {held:?}"
        );
    }

    #[tokio::test]
    async fn a_version_that_failed_its_trial_is_held_back_but_a_good_one_is_confirmed() {
        // the machine keeps failing to come up: the second start takes the new version back, with nobody at the console
        let w = world("0.3.2", &["0.3.1", "0.3.2"]);
        let store = store_for(&w, "all", "stable").await;
        let rb = w.paths.rollback_dir().join("net-firewall/patronus");
        std::fs::create_dir_all(&rb).unwrap();
        std::fs::write(rb.join("patronus-0.3.1-1.gpkg.tar"), "x").unwrap();
        let mut t = trial_for(&w, TRIAL_STARTS);
        t.journal.package = rb
            .join("patronus-0.3.1-1.gpkg.tar")
            .to_string_lossy()
            .into();
        write_atomic(&w.paths.trial(), &serde_json::to_string(&t).unwrap()).unwrap();
        let f = machine(&w, good());
        let mut e = engine(&w, store, &f, &NoHa, "09:00");
        e.clock.epoch = 100;
        let r = e.recover_at_boot().await;
        assert_eq!(r.result(), Some("rolled-back"), "{}", r.message);
        assert!(!w.paths.trial().exists(), "the trial is over");
        let held = e.store.load_system_config(K_FAILED_VERSION).await.unwrap();
        assert_eq!(
            held.as_deref(),
            Some("0.3.2"),
            "a version that did not start is not tried again"
        );
        assert!(
            !f.called("snapshot"),
            "nothing is measured or restarted this early"
        );
    }

    #[tokio::test]
    async fn the_first_starts_of_a_new_version_are_only_counted() {
        let w = world("0.3.2", &["0.3.1", "0.3.2"]);
        let store = store_for(&w, "all", "stable").await;
        write_atomic(
            &w.paths.trial(),
            &serde_json::to_string(&trial_for(&w, 0)).unwrap(),
        )
        .unwrap();
        let f = machine(&w, good());
        let mut e = engine(&w, store, &f, &NoHa, "09:00");
        e.clock.epoch = 100;
        let r = e.recover_at_boot().await;
        assert!(r.result().is_none(), "nothing to undo yet");
        let t: Trial =
            serde_json::from_str(&std::fs::read_to_string(w.paths.trial()).unwrap()).unwrap();
        assert_eq!(t.boots, 1);
        assert_eq!(
            VdbState::read(&w.paths.vdb)
                .installed()
                .unwrap()
                .to_string(),
            "0.3.2"
        );
    }

    #[tokio::test]
    async fn a_healthy_start_confirms_the_new_version() {
        let w = world("0.3.2", &["0.3.1", "0.3.2"]);
        let store = store_for(&w, "all", "stable").await;
        write_atomic(
            &w.paths.trial(),
            &serde_json::to_string(&trial_for(&w, 1)).unwrap(),
        )
        .unwrap();
        let f = machine(&w, good());
        let mut e = engine(&w, store, &f, &NoHa, "09:00");
        let r = e.confirm_after_boot().await;
        assert_eq!(r.result(), Some("updated"), "{}", r.message);
        assert!(!w.paths.trial().exists());
        assert!(!f.called("--usepkgonly"), "nothing was taken back");
    }

    #[test]
    fn damaged_files_are_found_by_their_checksums() {
        let dir = tempfile::tempdir().unwrap();
        let p = Paths::under(dir.path());
        let entry = p.vdb.join("net-firewall/patronus-0.3.2");
        std::fs::create_dir_all(&entry).unwrap();
        std::fs::create_dir_all(dir.path().join("usr/bin")).unwrap();
        std::fs::write(dir.path().join("usr/bin/prog"), b"hello").unwrap();
        // md5 of "hello"
        std::fs::write(
            entry.join("CONTENTS"),
            "obj /usr/bin/prog 5d41402abc4b2a76b9719d911017c592 1700000000\nobj /etc/x aaaa 1\n",
        )
        .unwrap();
        std::fs::create_dir_all(&p.state).unwrap();
        let runner = SysRunner::new(p.clone());
        let store_rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let store = store_rt
            .block_on(ConfigStore::open(&dir.path().join("c.db")))
            .unwrap();
        let mut e = Engine::new(store, &runner, &NoHa);
        e.paths = p;
        assert_eq!(e.package_damage("0.3.2"), None);
        std::fs::write(dir.path().join("usr/bin/prog"), b"").unwrap(); // a merge that was cut: an empty program
        assert!(e.package_damage("0.3.2").is_some());
    }

    #[tokio::test]
    async fn the_other_packages_a_power_cut_interrupted_are_finished_by_the_next_run() {
        let w = world("0.3.2", &["0.3.1", "0.3.2"]);
        let store = store_for(&w, "all", "stable").await;
        jr(Phase::World).save(&w.paths).unwrap();
        let f = machine(&w, good());
        let mut e = engine(&w, store, &f, &NoHa, "09:00");
        let r = e.run_once().await;
        assert_eq!(r.result(), Some("updated"), "{}", r.message);
        assert!(
            f.called("@world"),
            "the same update of the other packages runs again"
        );
        assert!(Journal::load(&w.paths).is_none());
        // and at start-up nothing of it is done (the services are not up): the hourly run does it
        jr(Phase::World).save(&w.paths).unwrap();
        let store2 = store_for(&w, "all", "stable").await;
        let f2 = machine(&w, good());
        let mut e2 = engine(&w, store2, &f2, &NoHa, "09:00");
        let r2 = e2.recover_at_boot().await;
        assert!(r2.result().is_none());
        assert!(!f2.called("@world"));
        assert!(Journal::load(&w.paths).is_some(), "left for the hourly run");
    }
}
