//! The update channel and mirror on the device: renders the typed
//! `update.*` settings ([`patronus_config::updates`]) into Portage
//! configuration, as root (sysops action `update_channel_apply`, and before
//! every update check and apply).
//!
//! Files written (every one starts with a "managed by Patronus" line and is
//! rewritten whole; nothing else in /etc/portage is touched):
//!
//! * `repos.conf/patronus.conf`: the Patronus overlay (location, sync type, mirror);
//! * `package.accept_keywords/patronus-channel`: what the channel accepts;
//! * `package.mask/patronus-channel`: what it refuses (the live ebuild outside
//!   `development`);
//! * `package.mask/patronus-channel-prerelease`: what the track keeps off: per release series
//!   `=net-firewall/patronus-X.Y.Z_p*` (the published builds, `stable` and `testing`) and
//!   `_alpha*`/`_beta*`/`_pre*`/`_rc*` (`stable`). Version wildcards, so an ebuild a later sync brings in is
//!   covered at once; the series list is refreshed after every sync (the `repo.postsync.d` hook below);
//! * `package.unmask/patronus-channel`: the INSTALLED version when the track would hide it, so Portage keeps
//!   seeing what runs;
//! * `package.mask/patronus-floor`: everything OLDER than the installed version. An update never goes back:
//!   without it `emerge -uUND` takes an older ebuild of the overlay (different IUSE than the image's own
//!   ebuild, so `--newuse` wants it) when the track hides every newer build, and plans a downgrade (or dies
//!   on the old ebuild's REQUIRED_USE);
//! * `repo.postsync.d/50-patronus-channel`: runs `patronus-cli update configure` after every sync of the
//!   overlay, also a hand-run `emerge --sync`, so the masks always cover what the sync brought in;
//! * `binrepos.conf/patronus.conf`: the optional binary package host (removed
//!   when none is set).

use patronus_config::update_policy::{Policy, Version};
use patronus_config::updates::{Channel, UpdateSettings, REPO_NAME};
use patronus_core::{Error, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

pub const HEADER: &str =
    "# managed by Patronus (System > Updates, settings update.*): edits are replaced\n";
pub const PACKAGE: &str = "net-firewall/patronus";
const PRERELEASE_TAGS: [&str; 4] = ["_alpha", "_beta", "_pre", "_rc"];

/// Portage keyword of the machine's architecture.
pub fn arch_keyword() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "riscv64" => "riscv",
        "x86" => "x86",
        "arm" => "arm",
        "powerpc64" => "ppc64",
        _ => "amd64",
    }
}

/// Where the rendered files go.
#[derive(Debug, Clone)]
pub struct PortagePaths {
    pub etc_portage: PathBuf,
}

impl Default for PortagePaths {
    fn default() -> Self {
        Self {
            etc_portage: std::env::var_os("PATRONUS_PORTAGE_CONFIGROOT")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/etc/portage")),
        }
    }
}

/// The version strings of the overlay's ebuilds of the package (`0.2.0`, `0.2.0_p202612251605`, `9999`).
fn overlay_pvs(repo_location: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(repo_location.join(PACKAGE))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            let ver = n.strip_suffix(".ebuild")?.strip_prefix("patronus-")?;
            Version::parse(ver).map(|_| ver.to_string())
        })
        .collect();
    v.sort();
    v.dedup();
    v
}

/// A published daily build: `<release>_p<stamp>` with a date stamp (8 digits for image builds, 12 for published
/// updates). `_p1` style patch releases are not daily builds.
pub fn is_daily(v: &Version) -> bool {
    v.patch.is_some_and(|p| p >= 10_000_000)
}

/// A published build or patch level of a release: any `_p` suffix (the only form of Patronus builds is `_p<stamp>`).
/// Portage's `=pkg-X.Y.Z_p*` matches every `_p<number>` of the series and nothing else (not `_pre1`, not `_rc1`).
pub fn is_post_release(v: &Version) -> bool {
    v.patch.is_some()
}

/// The release series (`X.Y.Z` before the first `_`) of every ebuild the overlay carries, live ebuild excluded.
pub fn series(repo_location: &Path) -> Vec<String> {
    let mut v: Vec<String> = overlay_pvs(repo_location)
        .iter()
        .filter(|p| Version::parse(p).is_some_and(|x| !x.live))
        .map(|p| p.split('_').next().unwrap_or(p).to_string())
        .collect();
    v.sort();
    v.dedup();
    v
}

/// Whether `ch` keeps `v` off the machine (a version the track does not offer).
pub fn hidden_by(ch: Channel, v: &Version) -> bool {
    match ch {
        Channel::Stable => v.pre.is_some() || is_post_release(v),
        Channel::Testing => is_post_release(v),
        Channel::Daily => false,
    }
}

/// What a channel keeps off the machine: stable refuses pre-releases and daily builds, testing refuses daily
/// builds, daily refuses nothing here. Per release series of the overlay and as version wildcards, so a build a
/// later sync brings in is covered without a rewrite. (Measured with Portage's own matcher: `=pkg-X.Y.Z_p*` takes
/// every `_p<number>` and neither `_pre1` nor `_rc1`; a prefix such as `_p20*` matches nothing, the comparison is
/// per version component.)
pub fn masked_atoms(repo_location: &Path, ch: Channel) -> Vec<String> {
    let mut v = Vec::new();
    for base in series(repo_location) {
        if ch == Channel::Stable {
            for t in PRERELEASE_TAGS {
                v.push(format!("={PACKAGE}-{base}{t}*"));
            }
        }
        if matches!(ch, Channel::Stable | Channel::Testing) {
            v.push(format!("={PACKAGE}-{base}_p*"));
        }
    }
    v.sort();
    v.dedup();
    v
}

/// The files for `s` (relative to /etc/portage), `None` content = remove.
pub fn render(
    s: &UpdateSettings,
    arch: &str,
    prerelease: &[String],
) -> Vec<(String, Option<String>)> {
    let mut repos = format!(
        "{HEADER}[{REPO_NAME}]\nlocation = {}\nsync-type = {}\nsync-uri = {}\nauto-sync = yes\npriority = 50\n",
        s.repo_location,
        s.sync_type(),
        s.overlay_uri
    );
    if s.sync_type() == "git" {
        repos.push_str("sync-depth = 1\n");
    }
    let kw = match s.channel {
        // releases are ~arch before 1.0; the accounts carry no keywords
        Channel::Stable | Channel::Testing | Channel::Daily => {
            format!("{HEADER}{PACKAGE} ~{arch}\nacct-user/patronus **\nacct-group/patronus **\n")
        }
    };
    let mask = format!("{HEADER}={PACKAGE}-9999\n");
    let pre = match s.channel {
        Channel::Stable | Channel::Testing => {
            let mut t = HEADER.to_string();
            for a in prerelease {
                t.push_str(a);
                t.push('\n');
            }
            Some(t)
        }
        _ => None,
    };
    let bin = (!s.binhost_uri.is_empty()).then(|| {
        format!(
            "{HEADER}[{REPO_NAME}]\npriority = 20\nsync-uri = {}\n",
            s.binhost_uri
        )
    });
    vec![
        ("repos.conf/patronus.conf".into(), Some(repos)),
        ("package.accept_keywords/patronus-channel".into(), Some(kw)),
        ("package.mask/patronus-channel".into(), Some(mask)),
        ("package.mask/patronus-channel-prerelease".into(), pre),
        ("binrepos.conf/patronus.conf".into(), bin),
    ]
}

/// The installed Patronus package: its version string as Portage's database spells it (`0.2.0_p20261226-r1`)
/// and the parsed version. The highest one when several are recorded (an interrupted merge).
pub fn installed_pkg() -> Option<(String, Version)> {
    let vdb = std::env::var_os("PATRONUS_VDB")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/db/pkg"));
    installed_pkg_in(&vdb)
}

/// [`installed_pkg`] for the package database at `vdb`.
pub fn installed_pkg_in(vdb: &Path) -> Option<(String, Version)> {
    // /var/db/pkg/net-firewall/patronus-0.3.1 (a directory per installed version; other packages of
    // the category, patronus-installer-..., do not parse as a version)
    std::fs::read_dir(vdb.join("net-firewall"))
        .ok()?
        .flatten()
        .filter_map(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            let pv = n.strip_prefix("patronus-")?.to_string();
            let v = Version::parse(&pv)?;
            Some((pv, v))
        })
        .max_by(|a, b| a.1.cmp(&b.1))
}

/// The installed Patronus package version, from Portage's package database.
pub fn installed_version() -> Option<Version> {
    installed_pkg().map(|(_, v)| v)
}

/// The two files that tie the masks to what is installed (`None` = remove the file): the unmask of the installed
/// version when the track hides it, and the floor that refuses everything older. A live (9999) or unknown
/// installation gets neither.
pub fn installed_files(
    ch: Channel,
    installed: Option<&(String, Version)>,
) -> Vec<(String, Option<String>)> {
    let (unmask, floor) = match installed {
        Some((pv, v)) if !v.live => (
            hidden_by(ch, v).then(|| format!("{HEADER}={PACKAGE}-{pv}\n")),
            Some(format!(
                "{HEADER}# an update never goes back: nothing older than what is installed is offered\n<{PACKAGE}-{pv}\n"
            )),
        ),
        _ => (None, None),
    };
    vec![
        ("package.unmask/patronus-channel".into(), unmask),
        ("package.mask/patronus-floor".into(), floor),
    ]
}

/// The `repo.postsync.d` hook: Portage runs it after every sync (also a hand-run `emerge --sync`) with the
/// repository name as the first argument; for the Patronus overlay it renews the masks.
pub const POSTSYNC_HOOK: &str = "repo.postsync.d/50-patronus-channel";

pub fn postsync_hook() -> String {
    format!(
        "#!/bin/sh\n{HEADER}[ \"$1\" = \"{REPO_NAME}\" ] || exit 0\nfor c in /usr/bin/patronus-cli /usr/local/bin/patronus-cli; do\n\t[ -x \"$c\" ] && {{ \"$c\" update configure >/dev/null 2>&1 || true; break; }}\ndone\nexit 0\n"
    )
}

/// Portage atoms the update policy keeps off the machine, so a hand-run `emerge -uDN @world`
/// respects it too (the setting is the one source; nothing here is a second copy of it):
/// `in-series` masks every version from the next series up; `none` masks everything newer than
/// what is installed. `all`, a policy that was never chosen and a manual click mask nothing.
pub fn policy_atoms(s: &UpdateSettings, installed: Option<&Version>) -> Vec<String> {
    if s.manual {
        return Vec::new();
    }
    match (s.policy, installed) {
        (Some(Policy::InSeries), Some(v)) if !v.live => {
            // the lowest version of the next series; `_alpha` sorts below every 0.4.x, 0.4.0_rc1 included
            let next = if v.major() == 0 {
                format!("0.{}_alpha", v.minor() + 1)
            } else {
                format!("{}_alpha", v.major() + 1)
            };
            vec![format!(">={PACKAGE}-{next}")]
        }
        (Some(Policy::None), Some(v)) if !v.live => vec![format!(">{PACKAGE}-{v}")],
        _ => Vec::new(),
    }
}

fn policy_file(s: &UpdateSettings, installed: Option<&Version>) -> Option<String> {
    let a = policy_atoms(s, installed);
    (!a.is_empty()).then(|| {
        let mut t = format!(
            "{HEADER}# update policy: {}\n",
            s.policy.map(|p| p.as_str()).unwrap_or("")
        );
        for l in a {
            t.push_str(&l);
            t.push('\n');
        }
        t
    })
}

/// `/etc/portage/<dir>` may be a plain file (Portage accepts both): turn it
/// into a directory keeping its content as `<dir>/local`.
pub(crate) fn ensure_dir(p: &Path) -> Result<()> {
    if p.is_file() {
        let tmp = p.with_extension("patronus-move");
        std::fs::rename(p, &tmp).map_err(|e| Error::Config(format!("{}: {e}", p.display())))?;
        std::fs::create_dir_all(p).map_err(|e| Error::Config(format!("{}: {e}", p.display())))?;
        std::fs::rename(&tmp, p.join("local"))
            .map_err(|e| Error::Config(format!("{}: {e}", p.display())))?;
    }
    std::fs::create_dir_all(p).map_err(|e| Error::Config(format!("{}: {e}", p.display())))
}

/// Write the files for `s` under `paths`; returns what was written/removed.
pub fn apply(s: &UpdateSettings, paths: &PortagePaths) -> Result<Value> {
    apply_with(s, paths, installed_pkg())
}

/// [`apply`] with the installed package given (what Portage's database says).
pub fn apply_with(
    s: &UpdateSettings,
    paths: &PortagePaths,
    installed: Option<(String, Version)>,
) -> Result<Value> {
    s.validate()?;
    let pre = masked_atoms(Path::new(&s.repo_location), s.channel);
    // The repos.conf entry names this directory. A router whose overlay was never synced has none,
    // and Portage (and the Packages page's readiness check) then refuse EVERY install, ::gentoo ones
    // included. An empty directory is a valid, not-yet-synced repository; the first sync fills it.
    std::fs::create_dir_all(&s.repo_location)
        .map_err(|e| Error::Config(format!("{}: {e}", s.repo_location)))?;
    let mut written = Vec::new();
    let mut removed = Vec::new();
    let mut files = render(s, arch_keyword(), &pre);
    files.push((
        "package.mask/patronus-policy".into(),
        policy_file(s, installed.as_ref().map(|i| &i.1)),
    ));
    files.extend(installed_files(s.channel, installed.as_ref()));
    files.push((POSTSYNC_HOOK.into(), Some(postsync_hook())));
    for (rel, content) in files {
        let f = paths.etc_portage.join(&rel);
        match content {
            Some(c) => {
                if let Some(d) = f.parent() {
                    ensure_dir(d)?;
                }
                let tmp = f.with_extension("tmp-patronus");
                std::fs::write(&tmp, c)
                    .and_then(|_| {
                        if rel == POSTSYNC_HOOK {
                            use std::os::unix::fs::PermissionsExt;
                            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
                        }
                        std::fs::rename(&tmp, &f)
                    })
                    .map_err(|e| Error::Config(format!("{}: {e}", f.display())))?;
                written.push(rel);
            }
            None => {
                if f.exists() {
                    std::fs::remove_file(&f)
                        .map_err(|e| Error::Config(format!("{}: {e}", f.display())))?;
                    removed.push(rel);
                }
            }
        }
    }
    Ok(json!({
        "channel": s.channel.as_str(),
        "overlay_uri": s.overlay_uri,
        "binhost_uri": s.binhost_uri,
        "written": written,
        "removed": removed,
        "masked_prereleases": pre.len(),
        "policy": s.policy.map(|p| p.as_str()),
        "manual": s.manual,
    }))
}

/// Shell run by the check job right after the sync: the masks must cover the ebuilds that sync just brought in (the
/// same thing the `repo.postsync.d` hook does for a hand-run sync).
pub fn prerelease_mask_script(_s: &UpdateSettings, _paths: &PortagePaths) -> String {
    "for c in /usr/bin/patronus-cli /usr/local/bin/patronus-cli; do [ -x \"$c\" ] && { \"$c\" update configure >/dev/null 2>&1 || true; break; }; done; ".to_string()
}

/// Settings from the `channel_settings` member of sysops params, if any.
pub fn from_params(params: &Value) -> Result<Option<UpdateSettings>> {
    match params.get("channel_settings") {
        None | Some(Value::Null) => Ok(None),
        Some(v) => serde_json::from_value::<UpdateSettings>(v.clone())
            .map(Some)
            .map_err(|e| Error::Config(format!("Invalid update settings: {e}"))),
    }
}

/// While a rollback merges the previous version back from its saved package, that exact version must be visible
/// even though the floor (older than installed) and the channel hide it: a `package.unmask` file for the one atom,
/// removed by [`rollback_unmask_clear`] when the merge is over. Returns the file written.
pub fn rollback_unmask_write(paths: &PortagePaths, version: &str) -> Result<PathBuf> {
    let f = paths.etc_portage.join("package.unmask/patronus-rollback");
    if let Some(d) = f.parent() {
        ensure_dir(d)?;
    }
    std::fs::write(
        &f,
        format!(
            "{HEADER}# only while a rollback merges the saved version back\n={PACKAGE}-{version}\n"
        ),
    )
    .map_err(|e| Error::Config(format!("{}: {e}", f.display())))?;
    Ok(f)
}

pub fn rollback_unmask_clear(paths: &PortagePaths) {
    let _ = std::fs::remove_file(paths.etc_portage.join("package.unmask/patronus-rollback"));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(ch: Channel, repo: &Path) -> UpdateSettings {
        UpdateSettings {
            channel: ch,
            repo_location: repo.display().to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn each_channel_renders_its_keywords_and_masks() {
        let r = Path::new("/var/db/repos/patronus");
        let pre = vec!["=net-firewall/patronus-1.0.0_rc1".to_string()];
        let f = |ch| render(&settings(ch, r), "arm64", &pre);
        let get = |v: &Vec<(String, Option<String>)>, k: &str| {
            v.iter().find(|(n, _)| n == k).unwrap().1.clone()
        };
        let st = f(Channel::Stable);
        assert!(get(&st, "repos.conf/patronus.conf")
            .unwrap()
            .contains("sync-uri = https://github.com/CanuteTheGreat/patronus-overlay.git\n"));
        assert!(get(&st, "package.accept_keywords/patronus-channel")
            .unwrap()
            .contains("net-firewall/patronus ~arm64\n"));
        assert!(get(&st, "package.mask/patronus-channel")
            .unwrap()
            .contains("=net-firewall/patronus-9999\n"));
        assert!(get(&st, "package.mask/patronus-channel-prerelease")
            .unwrap()
            .contains("=net-firewall/patronus-1.0.0_rc1\n"));
        assert_eq!(get(&st, "binrepos.conf/patronus.conf"), None);
        let te = f(Channel::Testing);
        // testing refuses only what the caller lists (masked_atoms: the daily builds)
        assert!(get(&te, "package.mask/patronus-channel-prerelease").is_some());
        let da = f(Channel::Daily);
        assert_eq!(get(&da, "package.mask/patronus-channel-prerelease"), None);
        assert!(get(&da, "package.accept_keywords/patronus-channel")
            .unwrap()
            .contains("net-firewall/patronus ~arm64\n"));
        assert!(get(&da, "package.mask/patronus-channel")
            .unwrap()
            .contains("9999"));
        assert!(get(&te, "package.mask/patronus-channel")
            .unwrap()
            .contains("9999"));
    }

    #[test]
    fn apply_writes_files_converts_plain_files_and_removes_stale_ones() {
        let d = tempfile::tempdir().unwrap();
        let repo = d.path().join("repo");
        std::fs::create_dir_all(repo.join(PACKAGE)).unwrap();
        for e in [
            "patronus-0.2.0.ebuild",
            "patronus-0.3.0_rc2.ebuild",
            "patronus-9999.ebuild",
            "metadata.xml",
        ] {
            std::fs::write(repo.join(PACKAGE).join(e), "").unwrap();
        }
        let etc = d.path().join("etc");
        std::fs::create_dir_all(&etc).unwrap();
        // an admin's single-file package.mask is kept as package.mask/local
        std::fs::write(etc.join("package.mask"), "=dev-lang/foo-1\n").unwrap();
        let paths = PortagePaths {
            etc_portage: etc.clone(),
        };
        let mut s = settings(Channel::Stable, &repo);
        s.binhost_uri = "https://pkgs.example.org/patronus".into();
        let out = apply_with(&s, &paths, None).unwrap();
        // two series (0.2.0, 0.3.0) x (alpha, beta, pre, rc, daily)
        assert_eq!(out["masked_prereleases"], 10);
        assert_eq!(
            std::fs::read_to_string(etc.join("package.mask/local")).unwrap(),
            "=dev-lang/foo-1\n"
        );
        let pre =
            std::fs::read_to_string(etc.join("package.mask/patronus-channel-prerelease")).unwrap();
        assert!(pre.contains("=net-firewall/patronus-0.3.0_rc*\n"), "{pre}");
        assert!(pre.contains("=net-firewall/patronus-0.2.0_p*\n"), "{pre}");
        assert!(!pre.contains("9999"));
        assert!(etc.join("binrepos.conf/patronus.conf").exists());
        // switching to daily drops the pre-release mask and the binhost
        s.channel = Channel::Daily;
        s.binhost_uri.clear();
        let out = apply_with(&s, &paths, None).unwrap();
        assert!(!etc
            .join("package.mask/patronus-channel-prerelease")
            .exists());
        assert!(!etc.join("binrepos.conf/patronus.conf").exists());
        assert_eq!(out["removed"].as_array().unwrap().len(), 2);
        assert!(etc.join(POSTSYNC_HOOK).exists());
        // invalid settings never touch the files
        s.overlay_uri = "nonsense".into();
        assert!(apply(&s, &paths).is_err());
    }

    #[test]
    fn masks_are_series_wildcards_that_leave_pre_and_patch_releases_apart() {
        let d = tempfile::tempdir().unwrap();
        let repo = d.path().join("repo");
        std::fs::create_dir_all(repo.join(PACKAGE)).unwrap();
        for e in [
            "patronus-0.2.0.ebuild",
            "patronus-0.2.0_p202612251605.ebuild",
            "patronus-0.2.0_p1.ebuild",
            "patronus-1.0.0_rc1.ebuild",
            "patronus-9999.ebuild",
        ] {
            std::fs::write(repo.join(PACKAGE).join(e), "").unwrap();
        }
        assert_eq!(series(&repo), vec!["0.2.0", "1.0.0"]);
        let st = masked_atoms(&repo, Channel::Stable);
        assert!(st.contains(&"=net-firewall/patronus-1.0.0_rc*".to_string()));
        assert!(st.contains(&"=net-firewall/patronus-0.2.0_p*".to_string()));
        // `_p*` does not reach `_pre1` (a pre-release is not a daily build) and the live ebuild has no series
        assert!(!st.iter().any(|a| a.contains("9999")));
        let te = masked_atoms(&repo, Channel::Testing);
        assert!(te.iter().all(|a| a.ends_with("_p*")), "{te:?}");
        assert!(masked_atoms(&repo, Channel::Daily).is_empty());
        let v = |s: &str| Version::parse(s).unwrap();
        assert!(is_daily(&v("0.2.0_p20261226")) && is_daily(&v("0.2.0_p202612251605")));
        assert!(!is_daily(&v("0.2.0_p1")) && !is_daily(&v("0.2.0")));
        assert!(hidden_by(Channel::Stable, &v("1.0.0_rc1")));
        assert!(!hidden_by(Channel::Testing, &v("1.0.0_rc1")));
        assert!(hidden_by(Channel::Testing, &v("0.2.0_p20261226")));
        // a `_p` patch level is hidden with the builds: Portage's wildcard cannot tell them apart (and Patronus has no other `_p` use)
        assert!(
            hidden_by(Channel::Stable, &v("0.2.0_p1")) && !hidden_by(Channel::Stable, &v("0.2.0"))
        );
        assert!(!hidden_by(Channel::Daily, &v("0.2.0_p20261226")));
    }

    #[test]
    fn the_installed_version_stays_visible_and_nothing_older_is_offered() {
        let pv = |s: &str| (s.to_string(), Version::parse(s).unwrap());
        let get = |v: &Vec<(String, Option<String>)>, k: &str| {
            v.iter().find(|(n, _)| n == k).unwrap().1.clone()
        };
        // an image build on a track that hides daily builds: unmasked, and the floor sits right below it
        let f = installed_files(Channel::Testing, Some(&pv("0.2.0_p20261226")));
        let un = get(&f, "package.unmask/patronus-channel").unwrap();
        assert!(
            un.contains("=net-firewall/patronus-0.2.0_p20261226\n"),
            "{un}"
        );
        let fl = get(&f, "package.mask/patronus-floor").unwrap();
        assert!(
            fl.contains("<net-firewall/patronus-0.2.0_p20261226\n"),
            "{fl}"
        );
        // the revision is part of the atom exactly as Portage's database spells it
        let f = installed_files(Channel::Stable, Some(&pv("0.2.0_p202612251605-r2")));
        assert!(get(&f, "package.mask/patronus-floor")
            .unwrap()
            .contains("<net-firewall/patronus-0.2.0_p202612251605-r2\n"));
        // a release on stable, or anything on daily: nothing to unmask
        assert_eq!(
            get(
                &installed_files(Channel::Stable, Some(&pv("0.2.0"))),
                "package.unmask/patronus-channel"
            ),
            None
        );
        assert_eq!(
            get(
                &installed_files(Channel::Daily, Some(&pv("0.2.0_p20261226"))),
                "package.unmask/patronus-channel"
            ),
            None
        );
        // live or unknown: no floor
        for i in [Some(pv("9999")), None] {
            assert_eq!(
                get(
                    &installed_files(Channel::Stable, i.as_ref()),
                    "package.mask/patronus-floor"
                ),
                None
            );
        }
    }

    #[test]
    fn apply_ties_the_masks_to_the_installed_version_and_installs_the_sync_hook() {
        let d = tempfile::tempdir().unwrap();
        let vdb = d.path().join("vdb");
        std::fs::create_dir_all(vdb.join("net-firewall/patronus-0.2.0_p20261226")).unwrap();
        // another package of the category does not count as a version
        std::fs::create_dir_all(vdb.join("net-firewall/patronus-motd-1-r9")).unwrap();
        let repo = d.path().join("repo");
        std::fs::create_dir_all(repo.join(PACKAGE)).unwrap();
        for e in [
            "patronus-0.2.0.ebuild",
            "patronus-0.2.0_p202612251605.ebuild",
        ] {
            std::fs::write(repo.join(PACKAGE).join(e), "").unwrap();
        }
        let etc = d.path().join("etc");
        let paths = PortagePaths {
            etc_portage: etc.clone(),
        };
        let s = settings(Channel::Stable, &repo);
        let inst = installed_pkg_in(&vdb);
        assert_eq!(inst.as_ref().unwrap().0, "0.2.0_p20261226");
        apply_with(&s, &paths, inst).unwrap();
        let rd = |f: &str| std::fs::read_to_string(etc.join(f)).unwrap();
        assert!(rd("package.mask/patronus-channel-prerelease")
            .contains("=net-firewall/patronus-0.2.0_p*\n"));
        assert!(rd("package.unmask/patronus-channel")
            .contains("=net-firewall/patronus-0.2.0_p20261226\n"));
        assert!(
            rd("package.mask/patronus-floor").contains("<net-firewall/patronus-0.2.0_p20261226\n")
        );
        let hook = rd(POSTSYNC_HOOK);
        assert!(
            hook.starts_with("#!/bin/sh\n") && hook.contains("\"patronus\""),
            "{hook}"
        );
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(etc.join(POSTSYNC_HOOK)).unwrap();
            assert_eq!(m.permissions().mode() & 0o777, 0o755);
        }
        let sh = std::process::Command::new("sh")
            .arg("-n")
            .arg(etc.join(POSTSYNC_HOOK))
            .status()
            .unwrap();
        assert!(sh.success());
    }

    #[test]
    fn policy_masks_hold_in_portage_itself() {
        let v = |s: &str| Version::parse(s).unwrap();
        let mk = |p: Option<Policy>, manual: bool| UpdateSettings {
            policy: p,
            manual,
            ..Default::default()
        };
        // before 1.0 the series is 0.MINOR: 0.3.x may not become 0.4
        assert_eq!(
            policy_atoms(&mk(Some(Policy::InSeries), false), Some(&v("0.3.4"))),
            vec![">=net-firewall/patronus-0.4_alpha"]
        );
        assert_eq!(
            policy_atoms(&mk(Some(Policy::InSeries), false), Some(&v("1.9.2"))),
            vec![">=net-firewall/patronus-2_alpha"]
        );
        assert_eq!(
            policy_atoms(
                &mk(Some(Policy::None), false),
                Some(&v("0.3.4_p202612231200"))
            ),
            vec![">net-firewall/patronus-0.3.4_p202612231200"]
        );
        // all, never chosen, a manual click, an unknown install and the live ebuild: no mask
        assert!(policy_atoms(&mk(Some(Policy::All), false), Some(&v("0.3.4"))).is_empty());
        assert!(policy_atoms(&mk(None, false), Some(&v("0.3.4"))).is_empty());
        assert!(policy_atoms(&mk(Some(Policy::None), true), Some(&v("0.3.4"))).is_empty());
        assert!(policy_atoms(&mk(Some(Policy::None), false), None).is_empty());
        // the mask atoms really sit where Portage orders them: 0.4.0_rc1 and 0.4.0 are inside
        assert!(v("0.4.0_rc1") >= v("0.4_alpha") && v("0.4.0") >= v("0.4_alpha"));
        assert!(v("0.3.9") < v("0.4_alpha") && v("0.3.9_p202701010000") < v("0.4_alpha"));
        assert!(v("2.0.0_rc1") >= v("2_alpha") && v("1.99.9") < v("2_alpha"));
    }

    #[test]
    fn policy_file_is_written_and_removed_with_the_setting() {
        let d = tempfile::tempdir().unwrap();
        let vdb = d.path().join("vdb");
        std::fs::create_dir_all(vdb.join("net-firewall/patronus-0.3.4")).unwrap();
        std::env::set_var("PATRONUS_VDB", &vdb);
        let etc = d.path().join("etc");
        let paths = PortagePaths {
            etc_portage: etc.clone(),
        };
        let repo = d.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        let mut s = settings(Channel::Stable, &repo);
        s.policy = Some(Policy::InSeries);
        apply(&s, &paths).unwrap();
        let t = std::fs::read_to_string(etc.join("package.mask/patronus-policy")).unwrap();
        assert!(t.contains(">=net-firewall/patronus-0.4_alpha\n"), "{t}");
        // a manual click lifts it for the run; switching to all removes it
        s.manual = true;
        apply(&s, &paths).unwrap();
        assert!(!etc.join("package.mask/patronus-policy").exists());
        s.manual = false;
        apply(&s, &paths).unwrap();
        assert!(etc.join("package.mask/patronus-policy").exists());
        s.policy = Some(Policy::All);
        apply(&s, &paths).unwrap();
        assert!(!etc.join("package.mask/patronus-policy").exists());
    }

    #[test]
    fn installed_systems_follow_releases_unless_a_daily_channel_is_chosen() {
        let d = tempfile::tempdir().unwrap();
        let repo = d.path().join("repo");
        std::fs::create_dir_all(repo.join(PACKAGE)).unwrap();
        for e in [
            "patronus-0.3.0.ebuild",
            "patronus-0.3.0_p202612231200.ebuild",
            "patronus-0.3.1_rc1.ebuild",
            "patronus-9999.ebuild",
        ] {
            std::fs::write(repo.join(PACKAGE).join(e), "").unwrap();
        }
        let daily = "=net-firewall/patronus-0.3.0_p*".to_string();
        let st = masked_atoms(&repo, Channel::Stable);
        assert!(
            st.contains(&daily) && st.contains(&"=net-firewall/patronus-0.3.1_rc*".to_string())
        );
        assert!(st.contains(&"=net-firewall/patronus-0.3.1_p*".to_string()));
        // testing keeps only the daily builds off; the release candidate stays visible
        let te = masked_atoms(&repo, Channel::Testing);
        assert!(
            te.contains(&daily) && !te.iter().any(|a| a.contains("_rc")),
            "{te:?}"
        );
        assert!(masked_atoms(&repo, Channel::Daily).is_empty());
        // the post-sync script renews the files through the package's own `update configure`
        let paths = PortagePaths {
            etc_portage: d.path().join("etc"),
        };
        let sh = prerelease_mask_script(&settings(Channel::Testing, &repo), &paths);
        assert!(
            sh.contains("patronus-cli") && sh.contains("update configure"),
            "{sh}"
        );
        assert!(std::process::Command::new("sh")
            .arg("-n")
            .arg("-c")
            .arg(&sh)
            .status()
            .unwrap()
            .success());
    }

    #[test]
    fn apply_creates_the_unsynced_overlay_directory() {
        // a router whose overlay was never synced: the repos.conf entry must not name a path that
        // does not exist, or every package install is refused ("not synced yet")
        let t = tempfile::tempdir().unwrap();
        let repo = t.path().join("var/db/repos/patronus");
        let etc = t.path().join("etc/portage");
        let paths = PortagePaths {
            etc_portage: etc.clone(),
        };
        assert!(!repo.exists());
        apply(&settings(Channel::Stable, &repo), &paths).unwrap();
        assert!(repo.is_dir());
        let conf = std::fs::read_to_string(etc.join("repos.conf/patronus.conf")).unwrap();
        assert!(conf.contains(&format!("location = {}", repo.display())));
    }
}
