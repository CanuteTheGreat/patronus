//! Update track and update policy: the two independent settings of the owner's design
//! (`update-policy-20261223/SPEC.md`, the same names, order and wording in Patronus and Horcrux).
//!
//! 1. TRACK, picked from the tracks that are really available for this machine (read from the
//!    published index by product, arch, init system and tier; never a fixed list, never an empty
//!    track): `stable` (releases), `testing` (release candidates), `daily` (main). The old channel
//!    `development` is `daily` now; stored values migrate, nobody changes track by updating.
//! 2. UPDATES (the policy):
//!    * `none`: nothing is installed and nothing is checked automatically; the manual Check and
//!      Update buttons keep working;
//!    * `in-series`: only updates inside the installed series. Series = the major number from 1.0
//!      on (1.2 -> 1.5, not 2.0); before 1.0 it is `0.MINOR` (0.3.1 -> 0.3.4, not 0.4.0);
//!    * `all`: also moves to a new series.
//!
//! Changing to a track whose newest version is OLDER than the installed one never downgrades: the
//! machine stays until that track passes the installed version.
//!
//! Everything in this file is pure (no I/O) except the store helpers at the bottom, so the small
//! routers' updater, the full routers' updater, the web page and the CLI share one decision.

use crate::store::ConfigStore;
use patronus_core::{Error, Result};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::BTreeMap;

pub const K_TRACK: &str = "update.track";
pub const K_POLICY: &str = "update.policy";
pub const K_WINDOW_START: &str = "update.window_start";
pub const K_WINDOW_END: &str = "update.window_end";
/// Random offset (minutes into the window), drawn once per device and then kept.
pub const K_OFFSET: &str = "update.offset_min";
/// Small routers: the owner allows the restart an update needs inside the window.
pub const K_RESTART_OK: &str = "update.restart_in_window";
/// The first-run wizard (or the page) asked the owner once.
pub const K_CHOSEN: &str = "update.chosen";
/// JSON of [`RunStatus`], written by the updater.
pub const K_STATUS: &str = "update.status";
pub const KEYS: &[&str] = &[
    K_TRACK,
    K_POLICY,
    K_WINDOW_START,
    K_WINDOW_END,
    K_OFFSET,
    K_RESTART_OK,
    K_CHOSEN,
];

pub const DEFAULT_WINDOW_START: &str = "03:00";
pub const DEFAULT_WINDOW_END: &str = "05:00";
/// The updater needs at least this much of the window left after the start offset.
pub const MIN_RUN_MINUTES: u32 = 30;

// ------------------------------------------------------------------------------------------ track

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Track {
    Stable,
    Testing,
    Daily,
}

impl Track {
    pub const ALL: [Track; 3] = [Track::Stable, Track::Testing, Track::Daily];

    pub fn as_str(self) -> &'static str {
        match self {
            Track::Stable => "stable",
            Track::Testing => "testing",
            Track::Daily => "daily",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Track::Stable => "Stable",
            Track::Testing => "Testing",
            Track::Daily => "Daily",
        }
    }

    /// One line, the same words as Horcrux.
    pub fn describe(self) -> &'static str {
        match self {
            Track::Stable => "releases",
            Track::Testing => "release candidates",
            Track::Daily => "the newest build of the main branch (test builds)",
        }
    }

    /// `development` (the old channel) is `daily`.
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "stable" | "release" | "releases" => Some(Track::Stable),
            "testing" | "rc" => Some(Track::Testing),
            "daily" | "development" | "devel" | "dev" | "live" => Some(Track::Daily),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------------------- policy

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Policy {
    None,
    InSeries,
    All,
}

impl Policy {
    pub const ALL: [Policy; 3] = [Policy::None, Policy::InSeries, Policy::All];

    pub fn as_str(self) -> &'static str {
        match self {
            Policy::None => "none",
            Policy::InSeries => "in-series",
            Policy::All => "all",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Policy::None => "None",
            Policy::InSeries => "In-series",
            Policy::All => "All",
        }
    }

    pub fn describe(self) -> &'static str {
        match self {
            Policy::None => NONE_WARNING,
            Policy::InSeries => "Only updates inside the installed series (1.2 to 1.5, never 2.0; before 1.0: 0.3.1 to 0.3.4, never 0.4.0). A newer series is shown, never installed.",
            Policy::All => "Also moves to a new series.",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s
            .trim()
            .to_ascii_lowercase()
            .replace(['_', ' '], "-")
            .as_str()
        {
            "none" | "off" | "no" | "manual" => Some(Policy::None),
            "in-series" | "inseries" | "series" | "minor" => Some(Policy::InSeries),
            "all" | "everything" => Some(Policy::All),
            _ => None,
        }
    }

    /// Does any automatic path act under this policy?
    pub fn automatic(self) -> bool {
        self != Policy::None
    }
}

/// The plain sentence the page shows next to `None` (SPEC: say it plainly).
pub const NONE_WARNING: &str = "Nothing is installed and nothing is checked automatically. Check and Update still work when you press them. Security fixes will not arrive.";
/// Shown under the track picker when Stable has no release yet (same words as Horcrux).
pub const STABLE_NONE_YET: &str = "Stable has no release yet";

// ---------------------------------------------------------------------------------------- version

/// A Patronus version as Portage orders it: `X.Y.Z`, optional `_alpha|_beta|_pre|_rc[N]`, optional
/// `_p<stamp>` (a daily build: above its release, below the next one). `9999` (the live ebuild) is
/// above everything. Anything else does not parse.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Version {
    pub nums: Vec<u64>,
    /// 0 alpha, 1 beta, 2 pre, 3 rc; `None` = a release.
    pub pre: Option<(u8, u64)>,
    pub patch: Option<u64>,
    pub live: bool,
}

impl Version {
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim().trim_start_matches('v');
        if s == "9999" {
            return Some(Version {
                nums: vec![9999],
                pre: None,
                patch: None,
                live: true,
            });
        }
        // an -rN ebuild revision does not change the version
        let s = match s.rsplit_once("-r") {
            Some((a, r)) if !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()) => a,
            _ => s,
        };
        let mut parts = s.split('_');
        let base = parts.next()?;
        let nums: Vec<u64> = base
            .split('.')
            .map(|p| p.parse().ok())
            .collect::<Option<_>>()?;
        if nums.is_empty() {
            return None;
        }
        let (mut pre, mut patch) = (None, None);
        for suf in parts {
            let (name, n) = {
                let i = suf.find(|c: char| c.is_ascii_digit()).unwrap_or(suf.len());
                (&suf[..i], suf[i..].parse::<u64>().ok())
            };
            match name {
                "alpha" => pre = Some((0, n.unwrap_or(0))),
                "beta" => pre = Some((1, n.unwrap_or(0))),
                "pre" => pre = Some((2, n.unwrap_or(0))),
                "rc" => pre = Some((3, n.unwrap_or(0))),
                "p" => patch = Some(n.unwrap_or(0)),
                _ => return None,
            }
        }
        Some(Version {
            nums,
            pre,
            patch,
            live: false,
        })
    }

    pub fn major(&self) -> u64 {
        self.nums[0]
    }

    pub fn minor(&self) -> u64 {
        self.nums.get(1).copied().unwrap_or(0)
    }

    /// The series: `0.MINOR` before 1.0, the major number from 1.0 on.
    pub fn series(&self) -> String {
        if self.major() == 0 {
            format!("0.{}", self.minor())
        } else {
            self.major().to_string()
        }
    }

    pub fn is_release(&self) -> bool {
        !self.live && self.pre.is_none() && self.patch.is_none()
    }

    pub fn is_rc(&self) -> bool {
        !self.live && self.pre.is_some()
    }

    pub fn is_daily(&self) -> bool {
        !self.live && self.patch.is_some()
    }

    /// The track a version belongs to: releases are `stable`, pre-releases `testing`, `_p` and
    /// the live ebuild `daily`.
    pub fn track(&self) -> Track {
        if self.live || self.is_daily() {
            Track::Daily
        } else if self.pre.is_some() {
            Track::Testing
        } else {
            Track::Stable
        }
    }

    /// The release this version is (or follows): `0.3.1_p2026..` -> `0.3.1`.
    pub fn base(&self) -> String {
        self.nums
            .iter()
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(".")
    }

    /// Series of a version string; `None` when it does not parse.
    pub fn series_of(s: &str) -> Option<String> {
        Self::parse(s).map(|v| v.series())
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.live {
            return write!(f, "9999");
        }
        write!(f, "{}", self.base())?;
        if let Some((k, n)) = self.pre {
            write!(f, "_{}{}", ["alpha", "beta", "pre", "rc"][k as usize], n)?;
        }
        if let Some(p) = self.patch {
            write!(f, "_p{p}")?;
        }
        Ok(())
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

impl Ord for Version {
    fn cmp(&self, o: &Self) -> Ordering {
        if self.live != o.live {
            return if self.live {
                Ordering::Greater
            } else {
                Ordering::Less
            };
        }
        let n = self.nums.len().max(o.nums.len());
        for i in 0..n {
            let (a, b) = (
                self.nums.get(i).copied().unwrap_or(0),
                o.nums.get(i).copied().unwrap_or(0),
            );
            if a != b {
                return a.cmp(&b);
            }
        }
        // a pre-release is below the release it leads to
        match (self.pre, o.pre) {
            (Some(a), Some(b)) if a != b => return a.cmp(&b),
            (Some(_), None) => return Ordering::Less,
            (None, Some(_)) => return Ordering::Greater,
            _ => {}
        }
        self.patch.unwrap_or(0).cmp(&o.patch.unwrap_or(0))
    }
}

// ----------------------------------------------------------------------------------- the decision

/// What the policy says about one candidate version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Verdict {
    /// Install it (automatic paths: only when the policy is not `none`).
    Install,
    /// Newer, but in a newer series and the policy is `in-series`: shown, never installed.
    NewerSeries,
    /// The policy is `none`: nothing automatic. (The manual buttons ignore this.)
    Held,
    /// Not newer than what is installed (never a downgrade).
    NotNewer,
}

pub fn judge(installed: &Version, candidate: &Version, policy: Policy) -> Verdict {
    if candidate <= installed {
        return Verdict::NotNewer;
    }
    match policy {
        Policy::None => Verdict::Held,
        Policy::All => Verdict::Install,
        Policy::InSeries => {
            if candidate.series() == installed.series() {
                Verdict::Install
            } else {
                Verdict::NewerSeries
            }
        }
    }
}

/// The outcome of looking at everything a track offers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct Pick {
    /// What an automatic update installs now (the newest allowed).
    pub install: Option<String>,
    /// The newest version of a NEWER series the policy did not allow (only `in-series`).
    pub newer_series: Option<String>,
    /// The newest version on the track at all.
    pub newest: Option<String>,
    /// The installed series gets no more fixes (the index says so), a newer series exists.
    pub series_closed: bool,
    /// The track's newest is older than what is installed: nothing happens until it passes.
    pub track_behind: bool,
    /// Plain sentence for the page.
    pub note: String,
}

/// Pick for `installed` from `candidates` (any order, unparsable entries ignored).
/// `supported_series`: series that still get fixes, from the index (empty = unknown).
pub fn pick(
    installed: &Version,
    policy: Policy,
    candidates: &[Version],
    supported_series: &[String],
) -> Pick {
    let newest = candidates.iter().max();
    let mut p = Pick {
        newest: newest.map(|v| v.to_string()),
        ..Default::default()
    };
    let Some(newest) = newest else {
        p.note = "This track offers no version for this machine.".into();
        return p;
    };
    if newest <= installed {
        p.track_behind = newest < installed;
        p.note = if p.track_behind {
            format!(
                "Staying on {installed} until this track passes it (no downgrade); its newest version is {newest}."
            )
        } else {
            "Up to date.".into()
        };
        return p;
    }
    let mut best_ok: Option<&Version> = None;
    let mut best_series: Option<&Version> = None;
    for c in candidates {
        match judge(installed, c, policy) {
            Verdict::Install if best_ok.is_none_or(|b| c > b) => best_ok = Some(c),
            Verdict::NewerSeries if best_series.is_none_or(|b| c > b) => best_series = Some(c),
            _ => {}
        }
    }
    p.install = best_ok.map(|v| v.to_string());
    p.newer_series = best_series.map(|v| v.to_string());
    let any_newer_series = candidates
        .iter()
        .any(|c| c.series() != installed.series() && c > installed);
    if any_newer_series
        && !supported_series.is_empty()
        && !supported_series.iter().any(|s| *s == installed.series())
    {
        p.series_closed = true;
    }
    p.note = match (&p.install, &p.newer_series, policy) {
        (_, _, Policy::None) => format!("Version {newest} is available. {NONE_WARNING}"),
        (Some(i), Some(s), _) => format!(
            "Version {i} will be installed. Version {s} is a new series and is not installed automatically."
        ),
        (Some(i), None, _) => format!("Version {i} will be installed."),
        (None, Some(s), _) => {
            let ns = Version::series_of(s).unwrap_or_default();
            if p.series_closed {
                format!(
                    "{} gets no more fixes; {ns} is available (version {s}). It is shown, not installed: Updates is In-series.",
                    installed.series()
                )
            } else {
                format!("Version {s} is a new series ({ns}). It is shown, not installed: Updates is In-series.")
            }
        }
        (None, None, _) => "Up to date.".into(),
    };
    p
}

/// Words for the track picker when the new track is behind the installed version.
pub fn track_change_note(installed: &Version, newest_on_track: Option<&Version>) -> Option<String> {
    let n = newest_on_track?;
    (n < installed).then(|| {
        format!(
            "Staying on {installed} until this track passes it (no downgrade); its newest version is {n}."
        )
    })
}

// ----------------------------------------------------------------------------------------- index

/// One published, installable version for one kind of machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub track: Track,
    pub version: String,
    /// `YYYY-MM-DD` (UTC) the build was published.
    pub date: String,
    #[serde(default)]
    pub arch: String,
    /// `openrc` or `systemd`; empty = either.
    #[serde(default)]
    pub init: String,
    /// `standard` (Gentoo, full router) or `embedded` (image).
    #[serde(default)]
    pub tier: String,
    /// Embedded: the board (`glinet,gl-ax1800`, `glinet,gl-ar750s-nor-nand`); empty = any.
    #[serde(default)]
    pub board: String,
    /// Embedded: image URL relative to the index (or absolute), size and sha256 of the file.
    #[serde(default)]
    pub image: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub sha256: String,
    /// Detached signature of the image (relative URL).
    #[serde(default)]
    pub sig: String,
}

/// The published index (`update-index.json`, signed with `update-index.json.asc`): everything a
/// machine needs to know what exists. Version 1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Index {
    pub schema: u32,
    pub product: String,
    /// RFC 3339 UTC.
    pub generated: String,
    /// Series that still get fixes (`0.3`, `0.4`, ...). Empty = not stated.
    #[serde(default)]
    pub supported_series: Vec<String>,
    pub entries: Vec<Entry>,
}

/// What a machine is, for filtering the index.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct Machine {
    pub arch: String,
    pub init: String,
    pub tier: String,
    pub board: String,
}

impl Entry {
    pub fn fits(&self, m: &Machine) -> bool {
        let ok = |have: &str, want: &str| have.is_empty() || want.is_empty() || have == want;
        ok(&self.arch, &m.arch)
            && ok(&self.init, &m.init)
            && ok(&self.tier, &m.tier)
            && ok(&self.board, &m.board)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrackInfo {
    pub track: Track,
    pub label: &'static str,
    pub describe: &'static str,
    pub newest: String,
    pub date: String,
}

impl Index {
    pub fn parse(text: &str) -> Result<Self> {
        let i: Index = serde_json::from_str(text)
            .map_err(|e| Error::Config(format!("Invalid update index: {e}")))?;
        if i.schema != 1 {
            return Err(Error::Config(format!(
                "Invalid update index: schema {} is not supported",
                i.schema
            )));
        }
        Ok(i)
    }

    fn matching<'a>(&'a self, m: &'a Machine) -> impl Iterator<Item = (&'a Entry, Version)> + 'a {
        self.entries
            .iter()
            .filter(|e| e.fits(m))
            .filter_map(|e| Version::parse(&e.version).map(|v| (e, v)))
            .filter(|(e, v)| v.track() == e.track || e.track == Track::Daily)
    }

    /// The tracks that really exist for this machine, each with its newest version and date.
    /// A track offers every release/candidate/daily at or below its own kind, so Testing shows
    /// Never an empty track.
    pub fn available_tracks(&self, m: &Machine) -> Vec<TrackInfo> {
        Track::ALL
            .iter()
            .filter_map(|t| {
                self.candidates(*t, m)
                    .into_iter()
                    .max_by(|a, b| a.1.cmp(&b.1))
                    // a track is only offered when it carries something of its own: Testing needs a
                    // release candidate ahead of the newest release, Daily a daily build ahead of it
                    .filter(|(_, v)| match t {
                        Track::Stable => true,
                        Track::Testing => v.is_rc(),
                        Track::Daily => v.is_daily(),
                    })
                    .map(|(e, v)| TrackInfo {
                        track: *t,
                        label: t.label(),
                        describe: t.describe(),
                        newest: v.to_string(),
                        date: e.date.clone(),
                    })
            })
            .collect()
    }

    /// Entries a track installs: stable = releases; testing = releases and candidates; daily =
    /// everything (a daily build is named after the release it follows, so it sorts above it).
    pub fn candidates(&self, t: Track, m: &Machine) -> Vec<(Entry, Version)> {
        self.matching(m)
            .filter(|(_, v)| match t {
                Track::Stable => v.is_release(),
                Track::Testing => v.is_release() || v.is_rc(),
                Track::Daily => !v.live,
            })
            .filter(|(e, _)| match t {
                // an entry published for the daily track only is not offered to the others
                Track::Daily => true,
                _ => e.track != Track::Daily,
            })
            .map(|(e, v)| (e.clone(), v))
            .collect()
    }

    pub fn pick_for(
        &self,
        installed: &Version,
        track: Track,
        policy: Policy,
        m: &Machine,
    ) -> (Pick, Option<Entry>) {
        let c = self.candidates(track, m);
        let versions: Vec<Version> = c.iter().map(|(_, v)| v.clone()).collect();
        let p = pick(installed, policy, &versions, &self.supported_series);
        let entry = p.install.as_ref().and_then(|iv| {
            c.iter()
                .find(|(_, v)| v.to_string() == *iv)
                .map(|(e, _)| e.clone())
        });
        (p, entry)
    }
}

// ---------------------------------------------------------------------------------------- window

/// `HH:MM` to minutes after midnight.
pub fn parse_hm(s: &str) -> Option<u32> {
    let (h, m) = s.trim().split_once(':')?;
    let (h, m): (u32, u32) = (h.parse().ok()?, m.parse().ok()?);
    (h < 24 && m < 60).then_some(h * 60 + m)
}

pub fn fmt_hm(min: u32) -> String {
    format!("{:02}:{:02}", (min / 60) % 24, min % 60)
}

/// The nightly window in local minutes after midnight; it may wrap midnight.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Window {
    pub start: u32,
    pub end: u32,
}

impl Window {
    pub fn default_window() -> Self {
        Window {
            start: parse_hm(DEFAULT_WINDOW_START).unwrap(),
            end: parse_hm(DEFAULT_WINDOW_END).unwrap(),
        }
    }

    pub fn parse(start: &str, end: &str) -> Result<Self> {
        let (Some(s), Some(e)) = (parse_hm(start), parse_hm(end)) else {
            return Err(Error::Config(
                "Invalid update window: use HH:MM times".into(),
            ));
        };
        let w = Window { start: s, end: e };
        if w.len() < MIN_RUN_MINUTES + 15 {
            return Err(Error::Config(format!(
                "Invalid update window: it must be at least {} minutes long",
                MIN_RUN_MINUTES + 15
            )));
        }
        Ok(w)
    }

    pub fn len(&self) -> u32 {
        (self.end + 1440 - self.start) % 1440
    }

    /// A zero-length window (start == end); `Window::new` refuses it, so this is only for completeness.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Latest offset that still leaves [`MIN_RUN_MINUTES`] of the window.
    pub fn max_offset(&self) -> u32 {
        self.len().saturating_sub(MIN_RUN_MINUTES)
    }

    /// A fresh random offset for this window (`rand01` in [0,1)); kept in the store afterwards.
    pub fn draw_offset(&self, rand01: f64) -> u32 {
        ((rand01.clamp(0.0, 0.999_999) * (self.max_offset() + 1) as f64) as u32)
            .min(self.max_offset())
    }

    /// Minutes since window start for local minute-of-day `now`, `None` when outside.
    pub fn since_start(&self, now: u32) -> Option<u32> {
        let d = (now + 1440 - self.start) % 1440;
        (d < self.len()).then_some(d)
    }

    /// May the updater start now? Inside the window, at or after `start + offset`.
    pub fn may_start(&self, now: u32, offset: u32) -> bool {
        self.since_start(now)
            .is_some_and(|d| d >= offset.min(self.max_offset()))
    }

    /// Minutes until the next permitted start (0 = now), local clock.
    pub fn minutes_until_start(&self, now: u32, offset: u32) -> u32 {
        if self.may_start(now, offset) {
            return 0;
        }
        let at = (self.start + offset.min(self.max_offset())) % 1440;
        (at + 1440 - now) % 1440
    }
}

// ---------------------------------------------------------------------------------------- health

/// What the updater measures before and after an update. `None` = could not be measured / not
/// configured (not a failure).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Health {
    /// Default route answers (an upstream address pings).
    pub wan: Option<bool>,
    /// The resolver answers a lookup.
    pub dns: Option<bool>,
    /// The DHCP server runs and answers (or is not configured).
    pub dhcp: Option<bool>,
    /// The firewall table is loaded and its rule count.
    pub firewall_loaded: Option<bool>,
    pub firewall_rules: Option<u64>,
    /// Each configured VPN (name -> up).
    #[serde(default)]
    pub vpn: BTreeMap<String, bool>,
    /// The web page answers on its port.
    pub web: Option<bool>,
}

/// A thing that got worse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Regression {
    pub what: String,
    pub detail: String,
}

/// Compare `after` with `before`: only something that worked before and does not now counts. A WAN
/// (or anything else) that was already down is not a failed update.
pub fn regressions(before: &Health, after: &Health) -> Vec<Regression> {
    let mut v = Vec::new();
    let mut flag = |what: &str, b: Option<bool>, a: Option<bool>, detail: &str| {
        if b == Some(true) && a == Some(false) {
            v.push(Regression {
                what: what.into(),
                detail: detail.into(),
            });
        }
    };
    flag(
        "WAN",
        before.wan,
        after.wan,
        "the internet connection worked before the update and does not now",
    );
    flag(
        "DNS",
        before.dns,
        after.dns,
        "name lookups worked before the update and do not now",
    );
    flag(
        "DHCP",
        before.dhcp,
        after.dhcp,
        "the DHCP server worked before the update and does not now",
    );
    flag(
        "Web page",
        before.web,
        after.web,
        "the web page answered before the update and does not now",
    );
    flag(
        "Firewall",
        before.firewall_loaded,
        after.firewall_loaded,
        "the firewall rules were loaded before the update and are not now",
    );
    if let (Some(b), Some(a)) = (before.firewall_rules, after.firewall_rules) {
        if b > 0 && after.firewall_loaded != Some(false) && a * 2 < b {
            v.push(Regression {
                what: "Firewall".into(),
                detail: format!("the firewall had {b} rules before the update and has {a} now"),
            });
        }
    }
    for (name, was_up) in &before.vpn {
        if *was_up && after.vpn.get(name) == Some(&false) {
            v.push(Regression {
                what: format!("VPN {name}"),
                detail: "the tunnel was up before the update and is not now".into(),
            });
        }
    }
    v
}

// ---------------------------------------------------------------------------------------- status

/// What the updater reports on the page (stored as JSON under [`K_STATUS`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct RunStatus {
    /// Unix seconds of the last check / of the last run, 0 = never.
    #[serde(default)]
    pub last_check: i64,
    #[serde(default)]
    pub last_run: i64,
    /// `ok`, `updated`, `up-to-date`, `skipped`, `failed`, `rolled-back`, `none` (never run).
    #[serde(default)]
    pub last_result: String,
    /// Plain words for the page: why it was skipped, what got worse, what was done.
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub from_version: String,
    #[serde(default)]
    pub to_version: String,
    #[serde(default)]
    pub regressions: Vec<Regression>,
    /// The installed program is replaced but the running one is the old one: a restart (small
    /// routers) or reboot is needed.
    #[serde(default)]
    pub reboot_needed: bool,
    /// Newest version seen on the track and the verdict text of the last check.
    #[serde(default)]
    pub newest_seen: String,
    #[serde(default)]
    pub note: String,
    /// Local date (`YYYY-MM-DD`) of the last automatic attempt: one attempt per night.
    #[serde(default)]
    pub last_attempt_day: String,
    /// HA: the other node was updated first / this node waits for it.
    #[serde(default)]
    pub ha_note: String,
    /// Problems the last run found after the update (a kernel that is not startable, an update Portage skipped, a directory
    /// mode that was wrong). Empty = none. The page shows them as problems, never as "done".
    #[serde(default)]
    pub problems: Vec<String>,
}

// -------------------------------------------------------------------------------- the settings

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UpdateConfig {
    pub track: Track,
    pub policy: Policy,
    pub window_start: String,
    pub window_end: String,
    pub offset_min: Option<u32>,
    pub restart_in_window: bool,
    /// The owner has chosen (wizard or page); false = the system keeps its old manual behaviour.
    pub chosen: bool,
}

impl Default for UpdateConfig {
    fn default() -> Self {
        // an existing system that was never asked stays manual (SPEC: "update brings the
        // setting, not a new behaviour"); new installs get Stable / In-series from the wizard
        UpdateConfig {
            track: Track::Stable,
            policy: Policy::None,
            window_start: DEFAULT_WINDOW_START.into(),
            window_end: DEFAULT_WINDOW_END.into(),
            offset_min: None,
            restart_in_window: false,
            chosen: false,
        }
    }
}

impl UpdateConfig {
    pub fn window(&self) -> Window {
        Window::parse(&self.window_start, &self.window_end)
            .unwrap_or_else(|_| Window::default_window())
    }

    /// What a new install starts with.
    pub fn new_install() -> Self {
        UpdateConfig {
            policy: Policy::InSeries,
            chosen: true,
            ..Default::default()
        }
    }
}

async fn get(store: &ConfigStore, k: &str) -> Option<String> {
    store
        .load_system_config(k)
        .await
        .ok()
        .flatten()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// The settings as stored, with the old `update.channel` migrated: `development` is `daily`.
pub async fn load(store: &ConfigStore) -> UpdateConfig {
    let mut c = UpdateConfig::default();
    let legacy = get(store, crate::updates::K_CHANNEL).await;
    if let Some(t) = get(store, K_TRACK)
        .await
        .or(legacy)
        .as_deref()
        .and_then(Track::parse)
    {
        c.track = t;
    }
    if let Some(p) = get(store, K_POLICY)
        .await
        .as_deref()
        .and_then(Policy::parse)
    {
        c.policy = p;
    }
    if let Some(s) = get(store, K_WINDOW_START).await {
        c.window_start = s;
    }
    if let Some(s) = get(store, K_WINDOW_END).await {
        c.window_end = s;
    }
    c.offset_min = get(store, K_OFFSET).await.and_then(|s| s.parse().ok());
    c.restart_in_window = get(store, K_RESTART_OK)
        .await
        .is_some_and(|s| matches!(s.as_str(), "1" | "yes" | "true" | "on"));
    c.chosen = get(store, K_CHOSEN).await.is_some();
    c
}

/// Fields of a change request; absent = unchanged.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConfigInput {
    #[serde(default)]
    pub track: Option<String>,
    #[serde(default)]
    pub policy: Option<String>,
    #[serde(default)]
    pub window_start: Option<String>,
    #[serde(default)]
    pub window_end: Option<String>,
    #[serde(default)]
    pub restart_in_window: Option<bool>,
}

/// Validate and store. `available` = tracks the index offers (empty = not known, accept any):
/// a track that is not available is refused. Returns the previous raw values for an undo.
pub async fn save(
    store: &ConfigStore,
    input: &ConfigInput,
    available: &[Track],
    rand01: f64,
) -> Result<Vec<(&'static str, String)>> {
    let mut raw: Vec<(&'static str, String)> = Vec::new();
    for k in KEYS.iter().chain([crate::updates::K_CHANNEL].iter()) {
        raw.push((
            k,
            store
                .load_system_config(k)
                .await
                .ok()
                .flatten()
                .unwrap_or_default(),
        ));
    }
    let before = raw.clone();
    let cur = load(store).await;
    let mut set: Vec<(&str, String)> = Vec::new();
    if let Some(t) = &input.track {
        let t = Track::parse(t).ok_or_else(|| {
            Error::Config(format!(
                "Invalid update settings: unknown track '{}' (stable, testing or daily)",
                t.trim()
            ))
        })?;
        if !available.is_empty() && !available.contains(&t) {
            return Err(Error::Config(format!(
                "Invalid update settings: the {} track has no version for this machine",
                t.as_str()
            )));
        }
        set.push((K_TRACK, t.as_str().into()));
        set.push((crate::updates::K_CHANNEL, String::new())); // migrated
    }
    if let Some(p) = &input.policy {
        let p = Policy::parse(p).ok_or_else(|| {
            Error::Config(format!(
                "Invalid update settings: unknown policy '{}' (none, in-series or all)",
                p.trim()
            ))
        })?;
        set.push((K_POLICY, p.as_str().into()));
    }
    let (ws, we) = (
        input
            .window_start
            .clone()
            .unwrap_or(cur.window_start.clone()),
        input.window_end.clone().unwrap_or(cur.window_end.clone()),
    );
    let w = Window::parse(&ws, &we)?;
    if input.window_start.is_some() || input.window_end.is_some() {
        set.push((K_WINDOW_START, fmt_hm(w.start)));
        set.push((K_WINDOW_END, fmt_hm(w.end)));
        // the offset must still fit the (possibly shorter) window
        if let Some(o) = cur.offset_min {
            if o > w.max_offset() {
                set.push((K_OFFSET, w.draw_offset(rand01).to_string()));
            }
        }
    }
    if cur.offset_min.is_none() {
        set.push((K_OFFSET, w.draw_offset(rand01).to_string()));
    }
    if let Some(b) = input.restart_in_window {
        set.push((K_RESTART_OK, if b { "yes" } else { "no" }.into()));
    }
    set.push((K_CHOSEN, "yes".into()));
    for (k, v) in &set {
        store.save_system_config(k, v).await?;
    }
    Ok(before)
}

pub async fn restore(store: &ConfigStore, before: &[(&'static str, String)]) -> Result<()> {
    for (k, v) in before {
        store.save_system_config(k, v).await?;
    }
    Ok(())
}

pub async fn load_status(store: &ConfigStore) -> RunStatus {
    get(store, K_STATUS)
        .await
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub async fn save_status(store: &ConfigStore, s: &RunStatus) -> Result<()> {
    store
        .save_system_config(K_STATUS, &serde_json::to_string(s).unwrap_or_default())
        .await
}

// ------------------------------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    #[test]
    fn versions_order_like_portage() {
        assert!(v("0.3.4") > v("0.3.1"));
        assert!(v("0.4.0_rc1") < v("0.4.0"));
        assert!(v("0.4.0_rc1") < v("0.4.0_rc2"));
        assert!(v("0.3.1_p202612231200") > v("0.3.1"));
        assert!(v("0.3.1_p202612231200") < v("0.3.2"));
        assert!(v("0.3.1_p202612231200") < v("0.3.2_rc1"));
        assert!(v("9999") > v("12.0.0"));
        assert_eq!(v("0.3.0-r2"), v("0.3.0"));
        assert!(v("1.10.0") > v("1.9.9"));
        assert!(Version::parse("abc").is_none());
        assert!(Version::parse("1.2.x").is_none());
        assert_eq!(v("v0.3.0").to_string(), "0.3.0");
    }

    #[test]
    fn series_before_and_after_one_point_zero() {
        assert_eq!(v("0.3.4").series(), "0.3");
        assert_eq!(v("0.4.0").series(), "0.4");
        assert_eq!(v("1.9.0").series(), "1");
        assert_eq!(v("1.2.7").series(), "1");
        assert_eq!(v("2.0.0").series(), "2");
        assert_eq!(v("0.3.1_p202612231200").series(), "0.3");
    }

    #[test]
    fn policy_matrix_and_series_edges() {
        let cases = [
            // installed, candidate, none, in-series, all
            (
                "0.3.1",
                "0.3.4",
                Verdict::Held,
                Verdict::Install,
                Verdict::Install,
            ),
            (
                "0.3.4",
                "0.4.0",
                Verdict::Held,
                Verdict::NewerSeries,
                Verdict::Install,
            ),
            (
                "1.9.2",
                "1.9.3",
                Verdict::Held,
                Verdict::Install,
                Verdict::Install,
            ),
            (
                "1.9.2",
                "2.0.0",
                Verdict::Held,
                Verdict::NewerSeries,
                Verdict::Install,
            ),
            (
                "1.2.0",
                "1.5.0",
                Verdict::Held,
                Verdict::Install,
                Verdict::Install,
            ),
            (
                "0.3.4",
                "0.3.4",
                Verdict::NotNewer,
                Verdict::NotNewer,
                Verdict::NotNewer,
            ),
            (
                "0.4.0",
                "0.3.9",
                Verdict::NotNewer,
                Verdict::NotNewer,
                Verdict::NotNewer,
            ),
        ];
        for (i, c, n, s, a) in cases {
            assert_eq!(judge(&v(i), &v(c), Policy::None), n, "{i}->{c} none");
            assert_eq!(
                judge(&v(i), &v(c), Policy::InSeries),
                s,
                "{i}->{c} in-series"
            );
            assert_eq!(judge(&v(i), &v(c), Policy::All), a, "{i}->{c} all");
        }
    }

    #[test]
    fn pick_installs_the_newest_inside_the_series_and_shows_the_next_one() {
        let c: Vec<Version> = ["0.3.2", "0.3.4", "0.4.0", "0.4.1"]
            .iter()
            .map(|s| v(s))
            .collect();
        let p = pick(&v("0.3.1"), Policy::InSeries, &c, &[]);
        assert_eq!(p.install.as_deref(), Some("0.3.4"));
        assert_eq!(p.newer_series.as_deref(), Some("0.4.1"));
        assert!(p.note.contains("0.3.4") && p.note.contains("not installed"));
        let p = pick(&v("0.3.4"), Policy::InSeries, &c, &["0.4".into()]);
        assert_eq!(p.install, None);
        assert!(p.series_closed, "0.3 no longer listed as supported");
        assert!(
            p.note.contains("0.3 gets no more fixes; 0.4 is available"),
            "{}",
            p.note
        );
        let p = pick(&v("0.3.4"), Policy::All, &c, &[]);
        assert_eq!(p.install.as_deref(), Some("0.4.1"));
        let p = pick(&v("0.3.4"), Policy::None, &c, &[]);
        assert_eq!(p.install, None);
        assert!(p.note.contains("Security fixes will not arrive"));
    }

    #[test]
    fn a_track_behind_the_installed_version_never_downgrades() {
        let c = vec![v("0.3.0"), v("0.3.1")];
        let p = pick(&v("0.3.4_p202612230000"), Policy::All, &c, &[]);
        assert!(p.track_behind && p.install.is_none());
        assert!(
            p.note.contains(
                "Staying on 0.3.4_p202612230000 until this track passes it (no downgrade)"
            ),
            "{}",
            p.note
        );
        assert!(track_change_note(&v("0.3.4"), Some(&v("0.3.1")))
            .unwrap()
            .contains("(no downgrade)"));
        assert!(track_change_note(&v("0.3.1"), Some(&v("0.3.4"))).is_none());
        // once the track passes the installed version it updates
        let c = vec![v("0.3.5")];
        assert_eq!(
            pick(&v("0.3.4_p1"), Policy::InSeries, &c, &[])
                .install
                .as_deref(),
            Some("0.3.5")
        );
    }

    fn entry(track: Track, version: &str, tier: &str, board: &str) -> Entry {
        Entry {
            track,
            version: version.into(),
            date: "2026-12-23".into(),
            arch: "x86_64".into(),
            init: String::new(),
            tier: tier.into(),
            board: board.into(),
            image: String::new(),
            size: 0,
            sha256: String::new(),
            sig: String::new(),
        }
    }

    #[test]
    fn only_tracks_that_really_exist_are_offered() {
        let idx = Index {
            schema: 1,
            product: "patronus".into(),
            generated: "2026-12-23T00:00:00Z".into(),
            supported_series: vec![],
            entries: vec![
                entry(Track::Stable, "0.3.0", "standard", ""),
                entry(Track::Daily, "0.3.0_p202612230300", "standard", ""),
                entry(Track::Stable, "0.3.0", "embedded", "glinet,gl-ax1800"),
            ],
        };
        let m = Machine {
            arch: "x86_64".into(),
            tier: "standard".into(),
            ..Default::default()
        };
        let t = idx.available_tracks(&m);
        let names: Vec<_> = t.iter().map(|t| t.track).collect();
        assert_eq!(
            names,
            vec![Track::Stable, Track::Daily],
            "no empty Testing track"
        );
        assert_eq!(t[1].newest, "0.3.0_p202612230300");
        // another board sees only its own images
        let ar750 = Machine {
            tier: "embedded".into(),
            board: "glinet,gl-ar750s-nor-nand".into(),
            ..Default::default()
        };
        assert!(idx.available_tracks(&ar750).is_empty());
        let ax = Machine {
            tier: "embedded".into(),
            board: "glinet,gl-ax1800".into(),
            ..Default::default()
        };
        assert_eq!(idx.available_tracks(&ax).len(), 1);
        // stable never carries a daily build, daily carries the releases too
        assert_eq!(idx.candidates(Track::Stable, &m).len(), 1);
        assert_eq!(idx.candidates(Track::Daily, &m).len(), 2);
    }

    #[test]
    fn index_parse_refuses_unknown_schema() {
        assert!(
            Index::parse("{\"schema\":2,\"product\":\"p\",\"generated\":\"\",\"entries\":[]}")
                .is_err()
        );
        assert!(Index::parse("nope").is_err());
        let i = Index::parse("{\"schema\":1,\"product\":\"patronus\",\"generated\":\"x\",\"entries\":[{\"track\":\"stable\",\"version\":\"0.3.0\",\"date\":\"2026-12-23\"}]}").unwrap();
        assert_eq!(i.entries.len(), 1);
    }

    #[test]
    fn window_default_is_three_to_five_and_offsets_spread() {
        let w = Window::default_window();
        assert_eq!((w.start, w.len()), (180, 120));
        assert_eq!(w.max_offset(), 90);
        assert_eq!(w.draw_offset(0.0), 0);
        assert!(w.draw_offset(0.999999) <= 90);
        // different devices land on different minutes
        let offs: std::collections::BTreeSet<u32> =
            (0..50).map(|i| w.draw_offset(i as f64 / 50.0)).collect();
        assert!(offs.len() > 30);
        // 02:59 outside; 03:00 start only with offset 0; with 20 min offset not before 03:20
        assert!(!w.may_start(179, 0));
        assert!(w.may_start(180, 0));
        assert!(!w.may_start(199, 20));
        assert!(w.may_start(200, 20));
        assert!(!w.may_start(300, 20), "05:00 is outside");
        assert_eq!(w.minutes_until_start(179, 20), 21);
    }

    #[test]
    fn window_may_wrap_midnight() {
        let w = Window::parse("23:00", "01:00").unwrap();
        assert_eq!(w.len(), 120);
        assert!(w.may_start(23 * 60 + 30, 0));
        assert!(w.may_start(30, 0));
        assert!(!w.may_start(2 * 60, 0));
        assert!(Window::parse("03:00", "03:20").is_err(), "too short");
        assert!(Window::parse("25:00", "03:20").is_err());
    }

    #[test]
    fn only_what_got_worse_counts() {
        let good = Health {
            wan: Some(true),
            dns: Some(true),
            dhcp: Some(true),
            firewall_loaded: Some(true),
            firewall_rules: Some(40),
            vpn: [("wg0".to_string(), true), ("ipsec1".to_string(), false)].into(),
            web: Some(true),
        };
        assert!(regressions(&good, &good).is_empty());
        // WAN already down before: not a failed update
        let mut before = good.clone();
        before.wan = Some(false);
        let mut after = good.clone();
        after.wan = Some(false);
        assert!(regressions(&before, &after).is_empty());
        // a VPN that was already down stays down: fine; one that was up and is not: worse
        let mut after = good.clone();
        after.vpn.insert("wg0".into(), false);
        let r = regressions(&good, &after);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].what, "VPN wg0");
        // several at once
        let bad = Health {
            wan: Some(false),
            dns: Some(false),
            dhcp: Some(true),
            firewall_loaded: Some(true),
            firewall_rules: Some(10),
            vpn: good.vpn.clone(),
            web: Some(false),
        };
        let r: Vec<_> = regressions(&good, &bad)
            .into_iter()
            .map(|r| r.what)
            .collect();
        assert!(r.contains(&"WAN".to_string()) && r.contains(&"DNS".to_string()));
        assert!(r.contains(&"Web page".to_string()) && !r.contains(&"VPN ipsec1".to_string()));
        assert!(
            r.iter().filter(|w| *w == "Firewall").count() == 1,
            "rule count fell 40 -> 10"
        );
        // a thing that could not be measured is never a failure
        let none = Health::default();
        assert!(regressions(&good, &none).is_empty());
    }

    #[tokio::test]
    async fn store_defaults_migration_and_save() {
        let store = ConfigStore::open_in_memory().await.unwrap();
        // an existing system that was never asked: manual, stable
        let c = load(&store).await;
        assert_eq!(
            (c.track, c.policy, c.chosen),
            (Track::Stable, Policy::None, false)
        );
        // the old channel migrates: development is daily
        store
            .save_system_config(crate::updates::K_CHANNEL, "development")
            .await
            .unwrap();
        assert_eq!(load(&store).await.track, Track::Daily);
        let before = save(
            &store,
            &ConfigInput {
                policy: Some("in-series".into()),
                ..Default::default()
            },
            &[],
            0.5,
        )
        .await
        .unwrap();
        let c = load(&store).await;
        assert_eq!(c.policy, Policy::InSeries);
        assert_eq!(
            c.track,
            Track::Daily,
            "setting the policy does not change the track"
        );
        assert!(c.chosen && c.offset_min.is_some());
        let off = c.offset_min;
        // picking a track that does not exist is refused
        assert!(save(
            &store,
            &ConfigInput {
                track: Some("testing".into()),
                ..Default::default()
            },
            &[Track::Stable],
            0.1
        )
        .await
        .is_err());
        // a valid change clears the legacy key and keeps the device's offset
        save(
            &store,
            &ConfigInput {
                track: Some("stable".into()),
                ..Default::default()
            },
            &[Track::Stable, Track::Daily],
            0.9,
        )
        .await
        .unwrap();
        let c = load(&store).await;
        assert_eq!(c.track, Track::Stable);
        assert_eq!(c.offset_min, off);
        restore(&store, &before).await.unwrap();
        assert_eq!(load(&store).await.policy, Policy::None);
        // a window change re-draws an offset that no longer fits
        save(
            &store,
            &ConfigInput {
                window_start: Some("03:00".into()),
                window_end: Some("04:00".into()),
                ..Default::default()
            },
            &[],
            0.99,
        )
        .await
        .unwrap();
        let c = load(&store).await;
        assert!(c.offset_min.unwrap() <= c.window().max_offset());
        assert!(save(
            &store,
            &ConfigInput {
                window_start: Some("03:00".into()),
                window_end: Some("03:10".into()),
                ..Default::default()
            },
            &[],
            0.1
        )
        .await
        .is_err());
    }

    #[tokio::test]
    async fn status_round_trips() {
        let store = ConfigStore::open_in_memory().await.unwrap();
        assert_eq!(load_status(&store).await, RunStatus::default());
        let s = RunStatus {
            last_result: "rolled-back".into(),
            regressions: vec![Regression {
                what: "DNS".into(),
                detail: "x".into(),
            }],
            reboot_needed: true,
            ..Default::default()
        };
        save_status(&store, &s).await.unwrap();
        assert_eq!(load_status(&store).await, s);
    }

    /// The vectors the small routers' shell port (ci/embedded-common/update-pick.awk) is tested with: the same file, so the
    /// two implementations cannot drift apart.
    #[test]
    fn shell_vectors_match() {
        let text = include_str!("../../../ci/embedded-common/tests/update-vectors.tsv");
        let mut n = 0;
        let mut bad: Vec<String> = Vec::new();
        for line in text
            .lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        {
            let f: Vec<&str> = line.split('|').collect();
            n += 1;
            match f[0] {
                "ver" => match (Version::parse(f[1]), f[2]) {
                    (Some(v), "ok") => {
                        assert_eq!(v.to_string(), f[3], "{line}");
                        assert_eq!(v.series(), f[4], "{line}");
                        assert_eq!(v.track().as_str(), f[5], "{line}");
                    }
                    (None, "bad") => {}
                    (r, _) => panic!("{line}: parsed as {r:?}"),
                },
                "cmp" => {
                    let o = v(f[1]).cmp(&v(f[2]));
                    let want = match f[3] {
                        "lt" => Ordering::Less,
                        "eq" => Ordering::Equal,
                        _ => Ordering::Greater,
                    };
                    assert_eq!(o, want, "{line}");
                }
                "pick" => {
                    let entries = f[5]
                        .split(';')
                        .filter(|e| !e.is_empty())
                        .map(|e| {
                            let mut p = e.split(':');
                            let track = Track::parse(p.next().unwrap()).unwrap();
                            let mut en =
                                entry(track, p.next().unwrap(), "embedded", p.next().unwrap_or(""));
                            en.arch = String::new();
                            en
                        })
                        .collect();
                    let idx = Index {
                        schema: 1,
                        product: "patronus".into(),
                        generated: "2026-12-23T00:00:00Z".into(),
                        supported_series: f[4]
                            .split(',')
                            .filter(|s| !s.is_empty())
                            .map(String::from)
                            .collect(),
                        entries,
                    };
                    let m = Machine {
                        arch: "aarch64".into(),
                        init: "openrc".into(),
                        tier: "embedded".into(),
                        board: "b1".into(),
                    };
                    let (p, e) = idx.pick_for(
                        &v(f[1]),
                        Track::parse(f[2]).unwrap(),
                        Policy::parse(f[3]).unwrap(),
                        &m,
                    );
                    let got = [
                        p.install.clone().unwrap_or_default(),
                        p.newer_series.clone().unwrap_or_default(),
                        p.newest.clone().unwrap_or_default(),
                        (p.track_behind as u8).to_string(),
                        (p.series_closed as u8).to_string(),
                    ];
                    if got.to_vec() != f[6..11].to_vec() {
                        bad.push(format!("{line}\n    rust says: {}", got.join("|")));
                    }
                    assert_eq!(e.map(|e| e.version).is_some(), !f[6].is_empty(), "{line}");
                }
                other => panic!("unknown vector kind {other}"),
            }
        }
        assert!(
            bad.is_empty(),
            "vector lines that disagree with the Rust code:\n{}",
            bad.join("\n")
        );
        assert!(n > 60, "vectors were read ({n})");
    }

    #[test]
    fn parse_aliases() {
        assert_eq!(Track::parse("Development"), Some(Track::Daily));
        assert_eq!(Track::parse("release"), Some(Track::Stable));
        assert_eq!(Policy::parse("In Series"), Some(Policy::InSeries));
        assert_eq!(Policy::parse("in_series"), Some(Policy::InSeries));
        assert_eq!(Policy::parse("sometimes"), None);
    }
}
