//! What this binary is: version, build time, commit and channel (release or daily).
//!
//! The single source for every place that shows or reports the build: `patronus --version`, the web UI
//! (About / System), the API, support bundles, the release file on every image and the device report
//! to Rustinion. The values come from the build (see `build.rs`); anything the build did not provide
//! reads `unknown`.

use chrono::{DateTime, Datelike, Duration, NaiveDate, TimeZone, Utc, Weekday};
use serde_json::{json, Value};

/// Release version of this build (the workspace version).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
const COMMIT: &str = env!("PATRONUS_BI_COMMIT");
const EPOCH: &str = env!("PATRONUS_BI_EPOCH");
const CHANNEL: &str = env!("PATRONUS_BI_CHANNEL");

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildInfo {
    pub version: String,
    /// Full commit id or `unknown`.
    pub commit: String,
    /// Build (commit) time, seconds since 1970 UTC.
    pub built_epoch: Option<i64>,
    /// `release`, `daily` or `unknown`.
    pub channel: String,
}

/// The build info compiled into this binary.
pub fn current() -> BuildInfo {
    BuildInfo::from_parts(VERSION, COMMIT, EPOCH, CHANNEL)
}

impl BuildInfo {
    pub fn from_parts(version: &str, commit: &str, epoch: &str, channel: &str) -> Self {
        BuildInfo {
            version: version.to_string(),
            commit: commit.to_string(),
            built_epoch: epoch.parse().ok(),
            channel: channel.to_string(),
        }
    }

    pub fn commit_short(&self) -> &str {
        if self.commit == "unknown" {
            "unknown"
        } else {
            &self.commit[..self.commit.len().min(8)]
        }
    }

    /// Build time as Pacific text for our own reports, `unknown` when the build gave none.
    pub fn built_pacific(&self) -> String {
        match self
            .built_epoch
            .and_then(|e| Utc.timestamp_opt(e, 0).single())
        {
            Some(t) => pacific(t),
            None => "unknown".to_string(),
        }
    }

    /// One line for `--version`, logs and reports.
    pub fn line(&self, name: &str) -> String {
        format!(
            "{name} {} ({}, built {}, commit {})",
            self.version,
            self.channel,
            self.built_pacific(),
            self.commit_short()
        )
    }

    /// Everything, as the API and the web UI report it. `built_epoch` lets a browser show its own zone.
    pub fn json(&self) -> Value {
        json!({
            "version": self.version,
            "channel": self.channel,
            "commit": self.commit,
            "commit_short": self.commit_short(),
            "built_epoch": self.built_epoch,
            "built_utc": self.built_epoch.and_then(|e| Utc.timestamp_opt(e, 0).single()).map(|t| t.to_rfc3339()),
            "built_pacific": self.built_pacific(),
        })
    }

    /// `/etc/os-release`-style `KEY=value` lines, the body of the release file on every tier.
    pub fn release_file(&self, name: &str) -> String {
        format!(
            "PATRONUS_VERSION={}\nPATRONUS_CHANNEL={}\nPATRONUS_COMMIT={}\nPATRONUS_BUILD_EPOCH={}\nPATRONUS_BUILD_TIME=\"{}\"\nPATRONUS_NAME={name}\n",
            self.version,
            self.channel,
            self.commit,
            self.built_epoch.map(|e| e.to_string()).unwrap_or_else(|| "unknown".into()),
            self.built_pacific(),
        )
    }
}

/// Fill the build markers of an HTML template: `@PATRONUS_VERSION@`, `@PATRONUS_CHANNEL@`,
/// `@PATRONUS_COMMIT@` (short) and `@PATRONUS_BUILD_EPOCH@` (a number or `unknown`; the page script turns it
/// into the browser's own zone).
pub fn fill_markers(html: &str) -> String {
    let b = current();
    html.replace("@PATRONUS_VERSION@", &b.version)
        .replace("@PATRONUS_CHANNEL@", &b.channel)
        .replace("@PATRONUS_COMMIT@", b.commit_short())
        .replace(
            "@PATRONUS_BUILD_EPOCH@",
            &b.built_epoch
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown".into()),
        )
}

/// US Pacific time (PST/PDT by the US rule: second Sunday of March 02:00 to first Sunday of November
/// 02:00 local), formatted `2026-12-23 19:04 PST`. No time zone database is needed on any tier.
pub fn pacific(t: DateTime<Utc>) -> String {
    let year = t.year();
    let nth_sunday = |month: u32, n: u32| -> NaiveDate {
        let first = NaiveDate::from_ymd_opt(year, month, 1).unwrap();
        let skip = (7 + Weekday::Sun.num_days_from_monday() as i64
            - first.weekday().num_days_from_monday() as i64)
            % 7;
        first + Duration::days(skip + 7 * (n as i64 - 1))
    };
    // DST starts 02:00 PST (10:00 UTC) and ends 02:00 PDT (09:00 UTC)
    let start = nth_sunday(3, 2).and_hms_opt(10, 0, 0).unwrap().and_utc();
    let end = nth_sunday(11, 1).and_hms_opt(9, 0, 0).unwrap().and_utc();
    let (off, name) = if t >= start && t < end {
        (-7, "PDT")
    } else {
        (-8, "PST")
    };
    format!(
        "{} {name}",
        (t + Duration::hours(off)).format("%Y-%m-%d %H:%M")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    #[test]
    fn pacific_winter_and_summer() {
        assert_eq!(pacific(at("2026-12-24T03:04:00Z")), "2026-12-23 19:04 PST");
        assert_eq!(pacific(at("2026-07-01T19:30:00Z")), "2026-07-01 12:30 PDT");
    }

    #[test]
    fn pacific_switches_on_the_right_instants() {
        // 2026: DST starts Sunday 8 March 02:00 PST, ends Sunday 1 November 02:00 PDT
        assert_eq!(pacific(at("2026-03-08T09:59:00Z")), "2026-03-08 01:59 PST");
        assert_eq!(pacific(at("2026-03-08T10:00:00Z")), "2026-03-08 03:00 PDT");
        assert_eq!(pacific(at("2026-11-01T08:59:00Z")), "2026-11-01 01:59 PDT");
        assert_eq!(pacific(at("2026-11-01T09:00:00Z")), "2026-11-01 01:00 PST");
    }

    #[test]
    fn missing_values_read_unknown_never_a_guess() {
        let b = BuildInfo::from_parts("0.3.0", "unknown", "unknown", "unknown");
        assert_eq!(b.built_epoch, None);
        assert_eq!(
            b.line("patronus"),
            "patronus 0.3.0 (unknown, built unknown, commit unknown)"
        );
        assert!(b
            .release_file("Patronus")
            .contains("PATRONUS_COMMIT=unknown"));
        assert_eq!(b.json()["built_epoch"], Value::Null);
    }

    #[test]
    fn full_line_and_release_file() {
        let b = BuildInfo::from_parts(
            "0.3.0",
            "0123456789abcdef0123456789abcdef01234567",
            "1798081440",
            "release",
        );
        assert_eq!(
            b.line("patronus"),
            "patronus 0.3.0 (release, built 2026-12-23 19:04 PST, commit 01234567)"
        );
        let f = b.release_file("Patronus");
        assert!(f.contains("PATRONUS_CHANNEL=release\n"));
        assert!(f.contains("PATRONUS_BUILD_EPOCH=1798081440\n"));
    }

    #[test]
    fn compiled_in_values_are_well_formed() {
        let b = current();
        assert_eq!(b.version, env!("CARGO_PKG_VERSION"));
        assert!(["release", "daily", "unknown"].contains(&b.channel.as_str()));
    }
}
