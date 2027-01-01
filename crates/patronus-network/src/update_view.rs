//! What the System > Updates page, `/api/system/updates/settings` and `patronus update status` show:
//! the update settings ([`patronus_config::update_policy`]) next to what is really available for this
//! machine (the index), what is installed, and what the last run did. One builder for the web page and the
//! console so they say the same words.
//!
//! Where availability comes from (never invented, never an empty track):
//! * standard tier (Gentoo): the synced overlay: the ebuild file names under
//!   `<repo_location>/net-firewall/patronus` become a synthetic [`Index`] (tier `standard`);
//! * embedded tier: the signed index the small-router updater caches at [`embedded_index_path`]
//!   (same [`Index`] schema); a missing file means "not checked yet".

use crate::update_channel::PACKAGE;
use patronus_config::update_policy as up;
use patronus_config::update_policy::{
    fmt_hm, track_change_note, Entry, Index, Machine, Pick, Policy, RunStatus, Track, UpdateConfig,
    Version, NONE_WARNING,
};
use patronus_config::updates::{self, Channel, UpdateSettings};
use patronus_config::ConfigStore;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

/// The channel settings the update jobs use: the layers of [`updates::resolve`], the channel taken
/// from the TRACK (the stored `development` and the old `update.channel` migrate to daily), the policy
/// only once the owner has chosen one. `manual`: a button press, the policy masks are lifted for this run.
pub async fn portage_settings(store: &ConfigStore, manual: bool) -> UpdateSettings {
    let mut s = updates::resolve(Some(store)).await;
    let cfg = up::load(store).await;
    let (track, policy) = effective(&cfg, &s.repo_location);
    s.channel = Channel::parse(track.as_str()).unwrap_or_default();
    s.policy = cfg.chosen.then_some(policy);
    s.manual = manual;
    s
}

/// The track and policy the standard tier really applies (Portage masks, the nightly run): the stored ones, unless the
/// daily-image rule or the fallback of [`Index::decide`] follows another track. Without a synced overlay or an installed
/// version nothing is known and the stored settings stand.
pub fn effective(cfg: &UpdateConfig, repo_location: &str) -> (Track, Policy) {
    effective_with(cfg, overlay_index(Path::new(repo_location)), installed())
}

/// [`effective`] for a given overlay index and installed version.
pub fn effective_with(
    cfg: &UpdateConfig,
    idx: Option<Index>,
    inst: Option<Version>,
) -> (Track, Policy) {
    let m = Machine {
        tier: "standard".into(),
        ..Default::default()
    };
    let (Some(idx), Some(inst)) = (idx, inst) else {
        return (cfg.track, cfg.policy);
    };
    let (p, _) = idx.decide(&inst, cfg.track, cfg.policy, cfg.default_origin, &m);
    let t = Track::parse(&p.effective_track).unwrap_or(cfg.track);
    // a fallback lifts the series rule: decide says which policy it applied
    let pol = Policy::parse(&p.effective_policy).unwrap_or(cfg.policy);
    (t, pol)
}

/// A random number in [0,1) from the standard library's randomly seeded hasher.
fn rand01() -> f64 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u64(std::process::id() as u64);
    (h.finish() >> 11) as f64 / (1u64 << 53) as f64
}

/// Validate and store a change of the update settings (the page, the API and the console all come
/// here). A track that is not offered for this machine is refused; saving the track you are on is
/// fine; nothing but the track field ever changes the track. Returns the previous raw values for an undo.
pub async fn change_settings(
    store: &ConfigStore,
    mut input: up::ConfigInput,
) -> patronus_core::Result<Vec<(&'static str, String)>> {
    let cur = up::load(store).await;
    let m = machine();
    let repo = updates::resolve(Some(store)).await.repo_location;
    let index = load_index(&m.tier, Path::new(&repo)).ok().flatten();
    if let Some(t) = input.track.as_deref().and_then(Track::parse) {
        if t == cur.track {
            input.track = None;
        } else if index.is_none() {
            return Err(patronus_core::Error::Config(
                "Invalid update settings: the tracks this machine can follow are not known yet. Run a check first."
                    .into(),
            ));
        }
    }
    let avail = available(index.as_ref(), &m);
    if input.track.is_some() && avail.is_empty() {
        return Err(patronus_core::Error::Config(
            "Invalid update settings: no track has a version for this machine yet".into(),
        ));
    }
    up::save(store, &input, &avail, rand01()).await
}

/// Where the embedded-tier updater leaves the verified index it last fetched.
pub fn embedded_index_path() -> PathBuf {
    std::env::var_os("PATRONUS_UPDATE_INDEX")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/patronus/update/index.json"))
}

fn release_value(key: &str) -> Option<String> {
    let p =
        std::env::var("PATRONUS_RELEASE_FILE").unwrap_or_else(|_| "/etc/patronus-release".into());
    let t = std::fs::read_to_string(p).ok()?;
    let pre = format!("{key}=");
    t.lines()
        .find_map(|l| l.strip_prefix(pre.as_str()))
        .map(|v| v.trim().trim_matches('"').to_string())
        .filter(|v| !v.is_empty())
}

/// `standard` or `embedded` (`PATRONUS_TIER` of the release file).
pub fn tier() -> String {
    release_value("PATRONUS_TIER").unwrap_or_else(|| "standard".into())
}

/// The machine as the index sees it. Embedded: the board and init decide (the board implies the arch).
pub fn machine() -> Machine {
    let tier = tier();
    if tier == "embedded" {
        Machine {
            arch: String::new(),
            init: release_value("INIT").unwrap_or_default(),
            tier,
            board: release_value("BOARD").unwrap_or_default(),
        }
    } else {
        Machine {
            arch: String::new(),
            init: String::new(),
            tier,
            board: String::new(),
        }
    }
}

/// The installed Patronus: Portage's package database, else what this binary is.
pub fn installed() -> Option<Version> {
    crate::update_channel::installed_version()
        .or_else(|| Version::parse(&patronus_core::buildinfo::current().version))
}

/// `YYYY-MM-DD` of a unix time.
fn day_of(secs: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp(secs, 0)
        .map(|d| d.format("%Y-%m-%d").to_string())
        .unwrap_or_default()
}

/// The standard tier's index: one entry per ebuild of the synced overlay. A daily build is dated by
/// its `_p<stamp>`, other versions by the file's time. `None` = the overlay was never synced.
pub fn overlay_index(repo_location: &Path) -> Option<Index> {
    let dir = std::fs::read_dir(repo_location.join(PACKAGE)).ok()?;
    let mut entries = Vec::new();
    for e in dir.flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        let Some(ver) = n
            .strip_suffix(".ebuild")
            .and_then(|s| s.strip_prefix("patronus-"))
        else {
            continue;
        };
        let Some(v) = Version::parse(ver) else {
            continue;
        };
        if v.live {
            continue;
        }
        let date = ver
            .split_once("_p")
            .map(|(_, p)| p.chars().take(8).collect::<String>())
            .filter(|p| p.len() == 8 && p.chars().all(|c| c.is_ascii_digit()))
            .map(|p| format!("{}-{}-{}", &p[..4], &p[4..6], &p[6..8]))
            .unwrap_or_else(|| {
                e.metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| day_of(d.as_secs() as i64))
                    .unwrap_or_default()
            });
        entries.push(Entry {
            track: v.track(),
            version: ver.to_string(),
            date,
            arch: String::new(),
            init: String::new(),
            tier: "standard".into(),
            board: String::new(),
            image: String::new(),
            size: 0,
            sha256: String::new(),
            sig: String::new(),
        });
    }
    Some(Index {
        schema: 1,
        product: "patronus".into(),
        generated: String::new(),
        supported_series: Vec::new(),
        entries,
    })
}

/// The cached embedded index. `Ok(None)` = no file yet (not checked); `Err` = unreadable or not an index.
pub fn embedded_index(path: &Path) -> Result<Option<Index>, String> {
    match std::fs::read_to_string(path) {
        Ok(t) => Index::parse(&t).map(Some).map_err(|e| e.to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

/// The index for this machine's tier. `Ok(None)` = not checked yet.
pub fn load_index(tier: &str, repo_location: &Path) -> Result<Option<Index>, String> {
    if tier == "embedded" {
        embedded_index(&embedded_index_path())
    } else {
        Ok(overlay_index(repo_location))
    }
}

/// The tracks this machine can really follow right now (empty = none, or not known yet).
pub fn available(index: Option<&Index>, m: &Machine) -> Vec<Track> {
    index
        .map(|i| i.available_tracks(m).into_iter().map(|t| t.track).collect())
        .unwrap_or_default()
}

fn unavailable_words(t: Track, checked: bool) -> String {
    if !checked {
        return "Not checked yet.".into();
    }
    match t {
        Track::Stable => patronus_config::update_policy::STABLE_NONE_YET.into(),
        Track::Testing => "Testing has no release candidate ahead of the newest release".into(),
        Track::Daily => "Daily has no build ahead of the newest release yet".into(),
    }
}

/// Minutes until the next automatic start and the words for it. `None` = nothing is scheduled.
pub fn next_run(
    cfg: &UpdateConfig,
    embedded: bool,
    now_min: u32,
    today: &str,
    status: &RunStatus,
) -> (Option<u32>, String) {
    if !cfg.policy.automatic() {
        return (None, "Nothing is scheduled: Updates is None.".into());
    }
    if embedded && !cfg.restart_in_window {
        return (
            None,
            "Nothing is scheduled: this router needs a restart to update, and the restart in the window is not allowed.".into(),
        );
    }
    let w = cfg.window();
    let off = cfg.offset_min.unwrap_or(0);
    let mut mins = w.minutes_until_start(now_min, off);
    if status.last_attempt_day == today && mins == 0 {
        // one attempt per night: the next one is tomorrow at the device's start time
        let at = (w.start + off.min(w.max_offset())) % 1440;
        mins = (at + 1440 - now_min) % 1440;
        if mins == 0 {
            mins = 1440;
        }
    }
    let at = fmt_hm((now_min + mins) % 1440);
    let text = if mins == 0 {
        "Now: inside the window.".to_string()
    } else {
        format!(
            "In {} h {:02} min, at {at} (device time).",
            mins / 60,
            mins % 60
        )
    };
    (Some(mins), text)
}

/// Everything the page and `patronus update status` show.
#[allow(clippy::too_many_arguments)]
pub fn view(
    cfg: &UpdateConfig,
    status: &RunStatus,
    installed: Option<&Version>,
    index: Option<&Index>,
    index_error: Option<&str>,
    m: &Machine,
    now_min: u32,
    today: &str,
) -> Value {
    let embedded = m.tier == "embedded";
    let checked = index.is_some();
    let infos = index.map(|i| i.available_tracks(m)).unwrap_or_default();
    let tracks: Vec<Value> = Track::ALL
        .iter()
        .map(|t| {
            let info = infos.iter().find(|i| i.track == *t);
            let newest = info.and_then(|i| Version::parse(&i.newest));
            json!({
                "track": t.as_str(),
                "label": t.label(),
                "describe": t.describe(),
                "available": info.is_some(),
                "version": info.map(|i| i.newest.clone()),
                "date": info.map(|i| i.date.clone()),
                "behind_note": installed.zip(newest.as_ref()).and_then(|(i, n)| track_change_note(i, Some(n))),
                "unavailable_note": info.is_none().then(|| unavailable_words(*t, checked)),
            })
        })
        .collect();
    let selected_available = infos.iter().any(|i| i.track == cfg.track);
    let pick: Option<Pick> = match (index, installed) {
        (Some(i), Some(inst)) => Some(
            i.decide(inst, cfg.track, cfg.policy, cfg.default_origin, m)
                .0,
        ),
        _ => None,
    };
    let behind_note = pick.as_ref().filter(|p| p.track_behind).and_then(|p| {
        installed
            .zip(p.newest.as_deref().and_then(Version::parse))
            .and_then(|(i, n)| track_change_note(i, Some(&n)))
    });
    let (next_min, next_text) = next_run(cfg, embedded, now_min, today, status);
    let w = cfg.window();
    let device_start = cfg
        .offset_min
        .map(|o| fmt_hm((w.start + o.min(w.max_offset())) % 1440));
    let reboot_word = if embedded { "restart" } else { "reboot" };
    let mut v = json!({
        // the field names Horcrux and Patronus share (NAMES.md): GET .../updates/status
        "policy": { "track": cfg.track.as_str(), "updates": cfg.policy.as_str() },
        "effective_track": cfg.track.as_str(),
        "series": installed.map(|v| v.series()),
        "series_note": pick.as_ref().filter(|p| !p.track_behind && !p.note.is_empty()).map(|p| p.note.clone()),
        "newer_series": pick.as_ref().and_then(|p| p.newer_series.clone()),
        "hold_note": behind_note.clone(),
        "last_check": status.last_check,
        "last_result": if status.last_result.is_empty() { "none" } else { status.last_result.as_str() },
        "next_run": next_text.clone(),
        "reboot_required": status.reboot_needed,
        "settings": {
            "track": cfg.track.as_str(),
            "policy": cfg.policy.as_str(),
            "updates": cfg.policy.as_str(),
            "window_start": cfg.window_start,
            "window_end": cfg.window_end,
            "offset_min": cfg.offset_min,
            "restart_in_window": cfg.restart_in_window,
            "chosen": cfg.chosen,
            "origin": if cfg.default_origin { "default" } else { "user" },
        },
        "tier": m.tier,
        "embedded": embedded,
        "installed": installed.map(|v| v.to_string()),
        "installed_info": installed.map(|v| json!({"version": v.to_string(), "series": v.series(), "track": v.track().as_str()})),
        "checked": checked,
        "index_error": index_error,
        "tracks": tracks,
        "selected_track_available": selected_available,
        "policies": Policy::ALL.iter().map(|p| json!({"id": p.as_str(), "label": p.label(), "describe": p.describe()})).collect::<Vec<_>>(),
        "none_warning": (cfg.policy == Policy::None).then_some(NONE_WARNING),
        "pick": pick.as_ref().map(|p| json!({
            "install": p.install, "newer_series": p.newer_series, "newest": p.newest,
            "series_closed": p.series_closed, "track_behind": p.track_behind, "note": p.note,
        })),
        "behind_note": behind_note,
        "window": {
            "start": cfg.window_start, "end": cfg.window_end, "offset_min": cfg.offset_min,
            "device_start": device_start,
            "applies": !embedded || cfg.restart_in_window,
        },
        "status": {
            "last_check": status.last_check,
            "last_run": status.last_run,
            "last_result": if status.last_result.is_empty() { "none" } else { status.last_result.as_str() },
            "message": status.message,
            "from_version": status.from_version,
            "to_version": status.to_version,
            "newest_seen": status.newest_seen,
            "regressions": status.regressions,
            "rolled_back": status.last_result == "rolled-back",
            "reboot_needed": status.reboot_needed,
            "reboot_word": reboot_word,
            "ha_note": status.ha_note,
            "next_run": next_text,
            "next_run_minutes": next_min,
        },
    });
    // added after the macro (json! hits its recursion limit on a literal this size)
    let eff = pick
        .as_ref()
        .map(|p| p.effective_track.as_str())
        .filter(|t| !t.is_empty())
        .unwrap_or(cfg.track.as_str());
    v["effective_track"] = json!(eff);
    v["track_note"] = json!(pick
        .as_ref()
        .map(|p| p.track_note.clone())
        .filter(|n| !n.is_empty()));
    v["pending"] = json!(pick
        .as_ref()
        .map(|p| json!({"text": p.why, "reason": p.why_code})));
    v["why_not_installed"] =
        json!(pick
            .as_ref()
            .map(|p| p.why.clone())
            .or_else(|| Some(if !checked {
                "Not checked yet: the versions that exist are found by the first update check."
                    .to_string()
            } else {
                "The installed version is not known, so nothing can be compared.".to_string()
            })));
    let newest: serde_json::Map<String, Value> = v["tracks"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|t| {
            (
                t["track"].as_str().unwrap_or("").to_string(),
                t["version"].clone(),
            )
        })
        .collect();
    v["newest"] = Value::Object(newest);
    v
}

/// What the page and the console say on a device that cannot install packages (the 16 MiB NOR GL-AR750S, or any image without the package updater).
pub const NO_PACKAGES_NOTE: &str = "Package updates are not available on this device (16 MiB flash: no room for a second system or for the signature check). Use a signed whole image.";

/// Per-package updates of the small routers (`patronus-pkg`, docs/embedded-routers.md 14): one row per package (installed, available, what
/// changes, whether only its service or the whole router restarts) and the words for them, which are written by `patronus-pkg table` itself so
/// the console and the page cannot drift apart. `Null` on the standard tier.
/// Paths can be moved for tests: `PATRONUS_PKG_TOOL` (the tool) and `PATRONUS_PKG_PLAN` (its plan.json).
pub fn packages_view(m: &Machine) -> Value {
    if m.tier != "embedded" {
        return Value::Null;
    }
    let tool =
        std::env::var("PATRONUS_PKG_TOOL").unwrap_or_else(|_| "/usr/sbin/patronus-pkg".into());
    if !Path::new(&tool).exists() {
        return json!({"available": false, "note": NO_PACKAGES_NOTE, "rows": [], "text": ""});
    }
    let plan = std::env::var("PATRONUS_PKG_PLAN")
        .unwrap_or_else(|_| "/var/lib/patronus/pkg/plan.json".into());
    let rows: Vec<Value> = std::fs::read_to_string(&plan)
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|v| v["packages"].as_array().cloned())
        .unwrap_or_default();
    let text = std::process::Command::new(&tool)
        .arg("table")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim_end().to_string())
        .unwrap_or_default();
    json!({"available": true, "note": null, "rows": rows, "text": text})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    fn repo(files: &[&str]) -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join(PACKAGE);
        std::fs::create_dir_all(&p).unwrap();
        for f in files {
            std::fs::write(p.join(f), "").unwrap();
        }
        d
    }

    fn std_machine() -> Machine {
        Machine {
            tier: "standard".into(),
            ..Default::default()
        }
    }

    #[test]
    fn overlay_gives_only_tracks_that_carry_something() {
        let d = repo(&[
            "patronus-0.3.0.ebuild",
            "patronus-9999.ebuild",
            "metadata.xml",
        ]);
        let i = overlay_index(d.path()).unwrap();
        let t = available(Some(&i), &std_machine());
        assert_eq!(t, vec![Track::Stable], "no rc and no daily: only stable");
        let d = repo(&[
            "patronus-0.3.0.ebuild",
            "patronus-0.4.0_rc1.ebuild",
            "patronus-0.4.0_p202612231200.ebuild",
            "patronus-9999.ebuild",
        ]);
        let i = overlay_index(d.path()).unwrap();
        let infos = i.available_tracks(&std_machine());
        assert_eq!(infos.len(), 3);
        let daily = infos.iter().find(|t| t.track == Track::Daily).unwrap();
        assert_eq!(daily.newest, "0.4.0_p202612231200");
        assert_eq!(daily.date, "2026-12-23");
        let testing = infos.iter().find(|t| t.track == Track::Testing).unwrap();
        assert_eq!(testing.newest, "0.4.0_rc1");
        let only_daily = repo(&["patronus-0.3.0_p202612231200.ebuild"]);
        let i = overlay_index(only_daily.path()).unwrap();
        let t = available(Some(&i), &std_machine());
        assert_eq!(
            t,
            vec![Track::Daily],
            "no release yet: stable is not offered"
        );
        assert_eq!(
            i.entries[0].date, "2026-12-23",
            "a daily build is dated by its stamp"
        );
    }

    #[test]
    fn a_never_synced_overlay_is_not_checked_yet() {
        let d = tempfile::tempdir().unwrap();
        assert!(overlay_index(d.path()).is_none());
        let cfg = UpdateConfig::new_install();
        let x = view(
            &cfg,
            &RunStatus::default(),
            Some(&v("0.3.0")),
            None,
            None,
            &std_machine(),
            600,
            "2026-12-23",
        );
        assert_eq!(x["checked"], false);
        assert!(x["tracks"]
            .as_array()
            .unwrap()
            .iter()
            .all(|t| t["available"] == false));
        assert_eq!(x["tracks"][0]["unavailable_note"], "Not checked yet.");
    }

    #[test]
    fn embedded_index_missing_bad_and_good() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("index.json");
        assert_eq!(embedded_index(&p), Ok(None));
        std::fs::write(&p, "{nope").unwrap();
        assert!(embedded_index(&p).is_err());
        std::fs::write(
            &p,
            r#"{"schema":1,"product":"patronus","generated":"2026-12-23T00:00:00Z","supported_series":["0.3"],
               "entries":[{"track":"stable","version":"0.3.1","date":"2026-12-20","tier":"embedded","board":"glinet,gl-ax1800"},
                          {"track":"stable","version":"0.3.9","date":"2026-12-21","tier":"embedded","board":"other,board"}]}"#,
        )
        .unwrap();
        let i = embedded_index(&p).unwrap().unwrap();
        let m = Machine {
            tier: "embedded".into(),
            board: "glinet,gl-ax1800".into(),
            ..Default::default()
        };
        let t = i.available_tracks(&m);
        assert_eq!(t.len(), 1, "only this board's entry counts");
        assert_eq!(t[0].newest, "0.3.1");
    }

    #[test]
    fn a_default_install_from_a_daily_image_shows_what_it_follows_and_why() {
        // the published state of 2026-12-31: the release 0.2.0 and the dailies above it
        let d = repo(&[
            "patronus-0.2.0.ebuild",
            "patronus-0.2.0_p202612221200.ebuild",
            "patronus-0.2.0_p202612301426.ebuild",
        ]);
        let i = overlay_index(d.path()).unwrap();
        let mut cfg = UpdateConfig::new_install();
        let st = RunStatus::default();
        let show = |cfg: &UpdateConfig| {
            view(
                cfg,
                &st,
                Some(&v("0.2.0_p202612221200")),
                Some(&i),
                None,
                &std_machine(),
                600,
                "2026-12-31",
            )
        };
        let x = show(&cfg);
        assert_eq!(x["effective_track"], "daily");
        assert!(
            x["track_note"]
                .as_str()
                .unwrap()
                .contains("came from a daily image"),
            "{x}"
        );
        assert_eq!(x["pick"]["install"], "0.2.0_p202612301426");
        assert_eq!(x["pending"]["reason"], "next-run");
        assert_eq!(x["newest"]["stable"], "0.2.0");
        assert_eq!(x["newest"]["daily"], "0.2.0_p202612301426");
        assert_eq!(x["newest"]["testing"], Value::Null);
        assert_eq!(x["installed"], "0.2.0_p202612221200");
        assert_eq!(x["settings"]["origin"], "default");
        // the same settings CHOSEN by a person: nothing changes for them, and the page says why nothing is installed
        cfg.default_origin = false;
        let x = show(&cfg);
        assert_eq!(x["effective_track"], "stable");
        assert_eq!(x["track_note"], Value::Null);
        assert_eq!(x["pick"]["install"], Value::Null);
        assert_eq!(x["pending"]["reason"], "behind");
        assert!(
            x["why_not_installed"]
                .as_str()
                .unwrap()
                .contains("Staying on 0.2.0_p202612221200"),
            "{x}"
        );
        // nothing to compare yet: still never silent
        let x = view(
            &cfg,
            &st,
            None,
            Some(&i),
            None,
            &std_machine(),
            600,
            "2026-12-31",
        );
        assert!(
            x["why_not_installed"]
                .as_str()
                .unwrap()
                .contains("not known"),
            "{x}"
        );
        let x = view(
            &cfg,
            &st,
            Some(&v("0.2.0")),
            None,
            None,
            &std_machine(),
            600,
            "2026-12-31",
        );
        assert!(
            x["why_not_installed"]
                .as_str()
                .unwrap()
                .contains("Not checked yet"),
            "{x}"
        );
    }

    #[test]
    fn effective_settings_for_portage_follow_the_rule_and_a_choice_is_kept() {
        let d = repo(&[
            "patronus-0.2.0.ebuild",
            "patronus-0.2.0_p202612301426.ebuild",
        ]);
        let idx = || overlay_index(d.path());
        let mut cfg = UpdateConfig::new_install();
        // a default install from a daily image: Daily, the policy is kept; Portage's masks get the Daily channel
        assert_eq!(
            effective_with(&cfg, idx(), Some(v("0.2.0_p202612221200"))),
            (Track::Daily, Policy::InSeries)
        );
        // nothing known: the stored settings stand
        assert_eq!(
            effective_with(&cfg, None, Some(v("0.2.0_p202612221200"))),
            (Track::Stable, Policy::InSeries)
        );
        assert_eq!(
            effective_with(&cfg, idx(), None),
            (Track::Stable, Policy::InSeries)
        );
        // chosen by a person: unchanged
        cfg.default_origin = false;
        assert_eq!(
            effective_with(&cfg, idx(), Some(v("0.2.0_p202612221200"))),
            (Track::Stable, Policy::InSeries)
        );
        // Stable with no release and only dailies: the fallback lifts the series rule, None stays None
        let d2 = repo(&[
            "patronus-0.2.0_p202612221200.ebuild",
            "patronus-0.3.0_p202612301426.ebuild",
        ]);
        assert_eq!(
            effective_with(
                &cfg,
                overlay_index(d2.path()),
                Some(v("0.2.0_p202612221200"))
            ),
            (Track::Daily, Policy::All)
        );
        cfg.policy = Policy::None;
        assert_eq!(
            effective_with(
                &cfg,
                overlay_index(d2.path()),
                Some(v("0.2.0_p202612221200"))
            ),
            (Track::Daily, Policy::None)
        );
    }

    #[test]
    fn view_says_the_policy_words() {
        let d = repo(&["patronus-0.3.1.ebuild", "patronus-0.4.0.ebuild"]);
        let i = overlay_index(d.path()).unwrap();
        let mut cfg = UpdateConfig::new_install();
        let st = RunStatus::default();
        let x = view(
            &cfg,
            &st,
            Some(&v("0.3.0")),
            Some(&i),
            None,
            &std_machine(),
            600,
            "2026-12-23",
        );
        assert_eq!(x["pick"]["install"], "0.3.1");
        assert_eq!(x["pick"]["newer_series"], "0.4.0");
        assert_eq!(x["none_warning"], Value::Null);
        cfg.policy = Policy::None;
        let x = view(
            &cfg,
            &st,
            Some(&v("0.3.0")),
            Some(&i),
            None,
            &std_machine(),
            600,
            "2026-12-23",
        );
        assert_eq!(
            x["none_warning"],
            patronus_config::update_policy::NONE_WARNING
        );
        // a track behind the installed version: nothing is downgraded, and it says so
        let x = view(
            &cfg,
            &st,
            Some(&v("0.5.0")),
            Some(&i),
            None,
            &std_machine(),
            600,
            "2026-12-23",
        );
        assert_eq!(x["pick"]["track_behind"], true);
        assert!(x["behind_note"]
            .as_str()
            .unwrap()
            .starts_with("Staying on 0.5.0 until this track passes it (no downgrade)"));
        assert!(x["tracks"][0]["behind_note"].is_string());
    }

    #[test]
    fn next_run_follows_policy_tier_window_and_device_offset() {
        let st = RunStatus::default();
        let mut cfg = UpdateConfig::new_install();
        cfg.offset_min = Some(40);
        // 02:00 now, window 03:00-05:00 + 40 min: 1 h 40 min
        let (m, t) = next_run(&cfg, false, 120, "d", &st);
        assert_eq!(m, Some(100));
        assert!(t.contains("03:40"), "{t}");
        // inside the window but before the device's start
        assert_eq!(next_run(&cfg, false, 3 * 60 + 10, "d", &st).0, Some(30));
        // after the start: now
        assert_eq!(next_run(&cfg, false, 4 * 60, "d", &st).0, Some(0));
        // already tried tonight: tomorrow
        let done = RunStatus {
            last_attempt_day: "d".into(),
            ..Default::default()
        };
        assert_eq!(
            next_run(&cfg, false, 4 * 60, "d", &done).0,
            Some(23 * 60 + 40)
        );
        // none and an embedded router that may not restart: nothing is scheduled
        cfg.policy = Policy::None;
        assert_eq!(next_run(&cfg, false, 120, "d", &st).0, None);
        cfg.policy = Policy::All;
        assert_eq!(next_run(&cfg, true, 120, "d", &st).0, None);
        cfg.restart_in_window = true;
        assert_eq!(next_run(&cfg, true, 120, "d", &st).0, Some(100));
    }

    #[tokio::test]
    async fn the_jobs_get_the_track_as_channel_the_policy_once_chosen_and_the_manual_flag() {
        let store = ConfigStore::open_in_memory().await.unwrap();
        // an old system: channel development, never asked
        store
            .save_system_config("update.channel", "development")
            .await
            .unwrap();
        let s = portage_settings(&store, false).await;
        assert_eq!(s.channel, Channel::Daily, "development is daily");
        assert_eq!(s.policy, None, "never chosen: no policy masks");
        assert!(!s.manual);
        // chosen: the policy travels; a button press lifts the masks for that run only
        store
            .save_system_config(up::K_POLICY, "in-series")
            .await
            .unwrap();
        store.save_system_config(up::K_CHOSEN, "yes").await.unwrap();
        store
            .save_system_config(up::K_TRACK, "testing")
            .await
            .unwrap();
        let s = portage_settings(&store, false).await;
        assert_eq!(
            (s.channel, s.policy, s.manual),
            (Channel::Testing, Some(Policy::InSeries), false)
        );
        let m = portage_settings(&store, true).await;
        assert!(m.manual);
        assert!(
            crate::update_channel::policy_atoms(&m, Some(&v("0.3.4"))).is_empty(),
            "the manual run is not held back"
        );
        // changing the window or the policy never moves the track
        let before = change_settings(
            &store,
            up::ConfigInput {
                policy: Some("all".into()),
                window_start: Some("01:00".into()),
                window_end: Some("04:00".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(up::load(&store).await.track, Track::Testing);
        // a track that is not offered (nothing synced) is refused and nothing else changes
        let e = change_settings(
            &store,
            up::ConfigInput {
                track: Some("stable".into()),
                policy: Some("none".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(e.contains("Invalid update settings"), "{e}");
        assert_eq!(up::load(&store).await.policy, Policy::All);
        up::restore(&store, &before).await.unwrap();
        assert_eq!(
            up::load(&store).await.policy,
            Policy::InSeries,
            "the undo puts the old values back"
        );
    }

    #[test]
    fn packages_view_reads_the_plan_and_the_tools_words() {
        let d = tempfile::tempdir().unwrap();
        let tool = d.path().join("patronus-pkg");
        std::fs::write(
            &tool,
            "#!/bin/sh\necho 'net-wireless/hostapd'\necho '  installed 2.10, available 2.11'\n",
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        let plan = d.path().join("plan.json");
        std::fs::write(&plan, r#"{"schema":1,"packages":[{"package":"net-wireless/hostapd","installed":"2.10","available":"2.11","action":"update","changes":"fixes","needs":"service","size":10}]}"#).unwrap();
        let m = Machine {
            tier: "embedded".into(),
            ..Default::default()
        };
        std::env::set_var("PATRONUS_PKG_TOOL", &tool);
        std::env::set_var("PATRONUS_PKG_PLAN", &plan);
        let v = packages_view(&m);
        assert_eq!(v["available"], true);
        assert_eq!(v["rows"][0]["available"], "2.11");
        assert_eq!(v["rows"][0]["needs"], "service");
        assert!(v["text"]
            .as_str()
            .unwrap()
            .contains("installed 2.10, available 2.11"));
        // a device without the tool says so in the same words everywhere
        std::env::set_var("PATRONUS_PKG_TOOL", d.path().join("missing"));
        let n = packages_view(&m);
        assert_eq!(n["available"], false);
        assert_eq!(n["note"], NO_PACKAGES_NOTE);
        assert_eq!(packages_view(&std_machine()), Value::Null);
        std::env::remove_var("PATRONUS_PKG_TOOL");
        std::env::remove_var("PATRONUS_PKG_PLAN");
    }
}
