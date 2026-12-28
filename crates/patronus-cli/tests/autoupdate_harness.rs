//! Integration harness for `patronus autoupdate run`: the REAL engine binary against fake
//! `emerge`/`emaint`/`quickpkg`/`patronus-be`/`ip`/`nft`/`ping`/`df`/`rc-service` on PATH in a temp
//! root (PATRONUS_AU_ROOT). The fakes keep their state as files in the root (a package database
//! directory per installed version, `-MERGING-` while a merge runs, a version file for the
//! "program") and can KILL THE ENGINE (kill -9 of their parent) at a named step, so every power-cut
//! point is a real killed process, and the next run has to recover from what was left behind.
//!
//! Fakes: everything outside the engine. Real: the engine, its lock, journal, stall detector,
//! store backup, status in the SQLite store, the policy decision.

use patronus_config::update_policy::{self, RunStatus};
use patronus_config::ConfigStore;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const LIB: &str = r#"
F="$FAKE"; R="$AU_ROOT"; V="$R/var/db/pkg/net-firewall"
echo "$(basename "$0") $*" >> "$F/calls.log"
die() { if [ "$FAKE_DIE_AT" = "$1" ] && [ ! -e "$F/died" ]; then touch "$F/died"; echo "$1" > "$F/died"; kill -9 $PPID; exit 137; fi; }
ver() { cat "$R/usr/bin/patronus-version" 2>/dev/null; }
cur() { ls "$V" 2>/dev/null | sed -n 's/^patronus-\([0-9][0-9.]*\)$/\1/p' | head -1; }
# a package database entry with the CONTENTS Portage writes (the program file, and for an "extra" one a file only that version has)
sum() { md5sum "$R$1" 2>/dev/null | cut -d' ' -f1; }
contents() { printf 'obj /usr/bin/patronus-version %s 1\n' "$(sum /usr/bin/patronus-version)" > "$1/CONTENTS"; [ -n "$2" ] && printf 'obj /usr/bin/patronus-extra-%s %s 1\n' "$2" "$(sum /usr/bin/patronus-extra-$2)" >> "$1/CONTENTS"; return 0; }
"#;

const FAKES: &[(&str, &str)] = &[
    (
        "patronus-be",
        r#"[ "$1" = "--help" ] && exit 0
[ "$1" = rollback ] && { echo "rollback $2" >> "$F/be-rollbacks"; exit 0; }
die snapshot
[ -n "$FAKE_SNAPSHOT_FAIL" ] && { echo "cannot snapshot: pool is full"; exit 1; }
echo "snapshot $2"; echo "$2" >> "$F/snapshots"
"#,
    ),
    (
        "emaint",
        r#"die sync
rc=${FAKE_SYNC_RC:-0}
echo " * Action: sync for repo: patronus, returned code = $rc"
exit $rc
"#,
    ),
    (
        "df",
        r#"echo "Filesystem 1024-blocks Used Available Capacity Mounted on"
echo "x 999999999 1 $(( ${FAKE_FREE_MB:-50000} * 1024 )) 1% /"
"#,
    ),
    (
        "quickpkg",
        r#"die quickpkg
p="$PKGDIR/net-firewall/patronus"; mkdir -p "$p"
echo "binary package of $(cur)" > "$p/patronus-$(cur)-1.gpkg.tar"
echo ">>> Building package for net-firewall/patronus-$(cur)"
"#,
    ),
    (
        "emerge",
        r#"last=""; for a in "$@"; do last="$a"; done
case "$*" in
  *--pretend*)
    die prove_pretend
    [ -n "$FAKE_PROVE_FAIL" ] && { echo "!!! masked by: use flag configuration mismatch"; exit 1; }
    echo "[binary  N     ] net-firewall/patronus-${last#*patronus-}"
    ;;
  *--fetchonly*)
    die prove_fetch
    [ -n "$FAKE_FETCH_FAIL" ] && { echo "!!! no binary package of ${last#*patronus-} on the binhost"; exit 1; }
    echo ">>> Fetching the binary package of ${last#*patronus-}"
    ;;
  *--nodeps*)
    die rollback_emerge
    [ -n "$FAKE_REINSTALL_FAIL" ] && { echo "!!! masked by: use flag configuration mismatch"; exit 1; }
    to="${last#*patronus-}"
    # like the real Portage: a -MERGING- directory of ANOTHER version is not its business
    for d in "$V"/patronus-[0-9]*; do rm -rf "$d"; done
    mkdir -p "$V/patronus-$to"; echo "$to" > "$R/usr/bin/patronus-version"; contents "$V/patronus-$to"
    echo "1: ::: completed emerge (1 of 1) net-firewall/patronus-$to to /" >> "$R/var/log/emerge.log"
    echo "restored $to from the binary package"
    ;;
  *"=net-firewall/patronus-"*)
    die emerge_start
    to="${last#*patronus-}"; from=$(cur)
    [ -n "$FAKE_EMERGE_FAIL" ] && { echo "!!! the build failed"; exit 1; }
    mkdir -p "$V/-MERGING-patronus-$to"; contents "$V/-MERGING-patronus-$to" "$to"; echo "$to" > "$R/usr/bin/patronus-version.new"
    [ -n "$FAKE_EMERGE_HANG" ] && sleep 600
    # half way: the program file is overwritten, a file only the new version has is there
    echo partial > "$R/usr/bin/patronus-version"; echo new > "$R/usr/bin/patronus-extra-$to"
    die emerge_mid
    rm -rf "$V/patronus-$from"; mkdir -p "$V/patronus-$to"
    mv "$R/usr/bin/patronus-version.new" "$R/usr/bin/patronus-version"; contents "$V/patronus-$to" "$to"; rm -rf "$V"/-MERGING-*
    die emerge_done
    echo "2: ::: completed emerge (1 of 1) net-firewall/patronus-$to to /" >> "$R/var/log/emerge.log"
    echo ">>> Installing net-firewall/patronus-$to"
    ;;
  *@world*)
    die world
    echo "world is up to date"
    ;;
  *) echo "emerge: unexpected $*"; exit 2 ;;
esac
"#,
    ),
    (
        "nft",
        r#"case "$*" in
  *"list tables"*)
    [ "$(ver)" != "$FAKE_OLD" ] && die health
    if [ "$(ver)" = "$FAKE_BROKEN" ]; then :; else echo "table inet patronus"; fi ;;
  *) printf 'table inet patronus {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\ttcp dport 22 accept\n\t\ttcp dport 443 accept\n\t\tudp dport 53 accept\n\t}\n}\n' ;;
esac
"#,
    ),
    (
        "ip",
        r#"case "$*" in
  *"route show default"*) [ -n "$FAKE_WAN_DOWN" ] || echo "default via 192.0.2.1 dev eth0" ;;
  *) : ;;
esac
"#,
    ),
    (
        "ping",
        r#"[ -n "$FAKE_WAN_DOWN" ] && exit 1; echo "1 received"; exit 0"#,
    ),
    (
        concat!("rc-", "service"),
        r#"case "$2" in
  status) echo " * status: started"; exit 0 ;;
  restart) [ "$(ver)" != "$FAKE_OLD" ] && die restart; echo "$1 restarted" >> "$F/svc.log" ;;
  stop) echo "$1 stopped" >> "$F/svc.log" ;;
esac
exit 0
"#,
    ),
    ("patronus-cli", r#"exit 0"#),
    ("reboot", r#"echo reboot >> "$F/reboots""#),
];

struct H {
    dir: tempfile::TempDir,
    bin: PathBuf,
    fake: PathBuf,
    root: PathBuf,
    db: PathBuf,
}

impl H {
    async fn new(policy: &str) -> H {
        let dir = tempfile::tempdir().unwrap();
        let (bin, fake, root) = (
            dir.path().join("bin"),
            dir.path().join("fake"),
            dir.path().join("root"),
        );
        for d in [&bin, &fake] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(fake.join("lib.sh"), LIB).unwrap();
        for (name, body) in FAKES {
            let p = bin.join(name);
            std::fs::write(&p, format!("#!/bin/sh\n. \"$FAKE/lib.sh\"\n{body}")).unwrap();
            let mut perm = std::fs::metadata(&p).unwrap().permissions();
            std::os::unix::fs::PermissionsExt::set_mode(&mut perm, 0o755);
            std::fs::set_permissions(&p, perm).unwrap();
        }
        for d in [
            "proc/sys/kernel",
            "var/db/pkg/net-firewall/patronus-0.3.1",
            "usr/bin",
            "var/log",
            "etc/portage",
            "var/lib/patronus",
        ] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        std::fs::write(root.join("proc/mounts"), "rpool/ROOT/gentoo / zfs rw 0 0\n").unwrap();
        std::fs::write(root.join("proc/sys/kernel/osrelease"), "6.12.0\n").unwrap();
        std::fs::write(root.join("usr/bin/patronus-version"), "0.3.1\n").unwrap();
        // the sums Portage records (the engine checks the files against them after a merge)
        let sum = Command::new("md5sum")
            .arg(root.join("usr/bin/patronus-version"))
            .output()
            .unwrap();
        let sum = String::from_utf8_lossy(&sum.stdout)
            .split_whitespace()
            .next()
            .unwrap()
            .to_string();
        std::fs::write(
            root.join("var/db/pkg/net-firewall/patronus-0.3.1/CONTENTS"),
            format!("obj /usr/bin/patronus-version {sum} 1\n"),
        )
        .unwrap();
        let ov = dir.path().join("overlay/net-firewall/patronus");
        std::fs::create_dir_all(&ov).unwrap();
        for v in ["0.3.1", "0.3.2", "0.4.0"] {
            std::fs::write(ov.join(format!("patronus-{v}.ebuild")), "").unwrap();
        }
        let db = root.join("var/lib/patronus/config.db");
        let h = H {
            dir,
            bin,
            fake,
            root,
            db,
        };
        h.set(&[
            ("update.policy", policy),
            ("update.track", "stable"),
            ("update.offset_min", "0"),
            ("update.chosen", "yes"),
        ])
        .await;
        h
    }

    async fn set(&self, kv: &[(&str, &str)]) {
        let st = ConfigStore::open(&self.db).await.unwrap();
        st.save_system_config(
            "update.repo_location",
            &self.dir.path().join("overlay").to_string_lossy(),
        )
        .await
        .unwrap();
        for (k, v) in kv {
            st.save_system_config(k, v).await.unwrap();
        }
    }

    fn engine(&self, now: &str, env: &[(&str, &str)], sub: &str) -> Output {
        let path = format!("{}:/usr/bin:/bin", self.bin.display());
        let mut c = Command::new(env!("CARGO_BIN_EXE_patronus-cli"));
        c.args(["--db", self.db.to_str().unwrap(), "autoupdate", sub])
            .env_clear()
            .env("PATH", path)
            .env("HOME", self.dir.path())
            .env("FAKE", &self.fake)
            .env("AU_ROOT", &self.root)
            .env("FAKE_OLD", "0.3.1")
            .env("PATRONUS_AU_ROOT", &self.root)
            .env("PATRONUS_DB", &self.db)
            .env("PATRONUS_VDB", self.root.join("var/db/pkg"))
            .env("PATRONUS_PORTAGE_CONFIGROOT", self.root.join("etc/portage"))
            .env("PATRONUS_AU_NOW", now)
            .env("PATRONUS_AU_HEALTH_TRIES", "2")
            .env("PATRONUS_AU_HEALTH_GAP_SECS", "0")
            .env("PATRONUS_AU_SYNC_DELAY_SECS", "0")
            .env("PATRONUS_AU_SERVICE_WAIT_SECS", "0")
            .env("PATRONUS_AU_STALL_TICK_MS", "200")
            .env("PATRONUS_AU_MIN_FREE_MB", "100")
            .env("PATRONUS_AU_MIN_FREE_TMP_MB", "100");
        for (k, v) in env {
            c.env(k, v);
        }
        c.output().unwrap()
    }

    fn run(&self, now: &str, env: &[(&str, &str)]) -> Output {
        self.engine(now, env, "run")
    }

    async fn status(&self) -> RunStatus {
        let st = ConfigStore::open(&self.db).await.unwrap();
        update_policy::load_status(&st).await
    }

    fn calls(&self) -> String {
        std::fs::read_to_string(self.fake.join("calls.log")).unwrap_or_default()
    }

    fn installed(&self) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(self.root.join("var/db/pkg/net-firewall"))
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    fn program(&self) -> String {
        std::fs::read_to_string(self.root.join("usr/bin/patronus-version"))
            .unwrap_or_default()
            .trim()
            .to_string()
    }

    fn journal(&self) -> bool {
        self.root
            .join("var/lib/patronus/autoupdate/run.json")
            .exists()
    }

    /// The machine is whole: exactly one installed version, no merge directory, the program file matches.
    fn assert_consistent(&self, want: &str) {
        assert_eq!(
            self.installed(),
            vec![format!("patronus-{want}")],
            "package database"
        );
        assert_eq!(self.program(), want, "program file");
        assert!(!self.journal(), "journal left behind");
    }
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn killed(o: &Output) -> bool {
    use std::os::unix::process::ExitStatusExt;
    o.status.signal() == Some(9)
}

const NIGHT: &str = "2026-12-24 03:30";
const NOON: &str = "2026-12-24 12:00";
const NIGHT2: &str = "2026-12-24 03:50";

#[tokio::test]
async fn a_good_update_in_the_window() {
    let h = H::new("in-series").await;
    h.set(&[("update.policy", "all")]).await;
    let o = h.run(NIGHT, &[]);
    assert!(o.status.success(), "{}", text(&o));
    h.assert_consistent("0.4.0");
    let st = h.status().await;
    assert_eq!(
        (st.last_result.as_str(), st.to_version.as_str()),
        ("updated", "0.4.0"),
        "{st:?}"
    );
    let c = h.calls();
    assert!(
        c.contains("patronus-be snapshot pre-upgrade-autoupdate-"),
        "{c}"
    );
    assert!(c.find("snapshot").unwrap() < c.find("quickpkg").unwrap());
    assert!(
        c.find("quickpkg").unwrap()
            < c.find("emerge --ask=n --color=n --nospinner --quiet-build=y --oneshot")
                .unwrap()
    );
    // same night again: nothing at all
    std::fs::remove_file(h.fake.join("calls.log")).unwrap();
    h.run(NIGHT2, &[]);
    assert_eq!(h.calls(), "", "one attempt per night");
}

#[tokio::test]
async fn in_series_does_not_cross_into_the_next_series() {
    let h = H::new("in-series").await;
    let o = h.run(NIGHT, &[]);
    assert!(o.status.success(), "{}", text(&o));
    // 0.3.1 -> 0.3.2 only: 0.4.0 is a new series (before 1.0) and is only shown
    h.assert_consistent("0.3.2");
    assert!(!h.calls().contains("patronus-0.4.0"));
    assert!(h.status().await.newest_seen.contains("0.4.0"));
}

#[tokio::test]
async fn policy_none_does_nothing_at_all() {
    let h = H::new("none").await;
    let o = h.run(NIGHT, &[]);
    assert!(o.status.success());
    assert_eq!(h.calls(), "", "no command, so no network contact");
    assert!(!h.root.join("var/lib/patronus/autoupdate").exists());
    assert!(!h.root.join("run/lock").exists());
    h.assert_consistent("0.3.1");
}

#[tokio::test]
async fn outside_the_window_and_before_the_offset_nothing_happens() {
    let h = H::new("all").await;
    h.run(NOON, &[]);
    assert_eq!(h.calls(), "");
    h.set(&[("update.offset_min", "60")]).await;
    h.run("2026-12-24 03:10", &[]);
    assert_eq!(h.calls(), "", "this device starts at 04:00");
    h.run("2026-12-24 04:05", &[]);
    assert!(h.calls().contains("emerge"));
}

#[tokio::test]
async fn a_broken_new_version_goes_back_by_itself() {
    let h = H::new("all").await;
    let o = h.run(NIGHT, &[("FAKE_BROKEN", "0.4.0")]);
    assert_eq!(
        o.status.code(),
        Some(1),
        "rolled back is reported to the unit: {}",
        text(&o)
    );
    h.assert_consistent("0.3.1");
    let st = h.status().await;
    assert_eq!(st.last_result, "rolled-back", "{st:?}");
    assert!(
        st.regressions.iter().any(|r| r.what == "Firewall"),
        "{:?}",
        st.regressions
    );
    assert!(h.calls().contains("--usepkgonly"));
    assert!(!h.calls().contains("reboot"));
}

#[tokio::test]
async fn a_wan_that_was_down_before_is_not_a_failed_update() {
    let h = H::new("all").await;
    let o = h.run(NIGHT, &[("FAKE_WAN_DOWN", "1")]);
    assert!(o.status.success(), "{}", text(&o));
    h.assert_consistent("0.4.0");
    assert_eq!(h.status().await.last_result, "updated");
}

#[tokio::test]
async fn no_snapshot_no_update() {
    // patronus-be fails
    let h = H::new("all").await;
    let o = h.run(NIGHT, &[("FAKE_SNAPSHOT_FAIL", "1")]);
    assert!(o.status.success(), "{}", text(&o));
    h.assert_consistent("0.3.1");
    let st = h.status().await;
    assert_eq!(st.last_result, "skipped");
    assert!(st.message.contains("snapshot failed"), "{}", st.message);
    assert!(!h.calls().contains("--oneshot"));
    // no ZFS root: skipped before any network contact
    let h = H::new("all").await;
    std::fs::write(h.root.join("proc/mounts"), "/dev/vda2 / ext4 rw 0 0\n").unwrap();
    h.run(NIGHT, &[]);
    h.assert_consistent("0.3.1");
    assert_eq!(h.status().await.last_result, "skipped");
    assert!(
        !h.calls().contains("emaint") && !h.calls().contains("emerge"),
        "{}",
        h.calls()
    );
}

#[tokio::test]
async fn a_full_disk_is_refused() {
    let h = H::new("all").await;
    h.run(NIGHT, &[("FAKE_FREE_MB", "10")]);
    h.assert_consistent("0.3.1");
    let st = h.status().await;
    assert_eq!(st.last_result, "skipped");
    assert!(st.message.contains("MiB free"), "{}", st.message);
    assert!(!h.calls().contains("patronus-be snapshot"));
}

#[tokio::test]
async fn a_failed_sync_is_retried_and_recorded() {
    let h = H::new("all").await;
    h.run(
        NIGHT,
        &[("FAKE_SYNC_RC", "1"), ("PATRONUS_AU_SYNC_RETRIES", "2")],
    );
    assert_eq!(h.calls().matches("emaint").count(), 3);
    assert_eq!(h.status().await.last_result, "failed");
    h.assert_consistent("0.3.1");
}

#[tokio::test]
async fn a_stalled_emerge_is_killed_and_the_half_install_is_undone() {
    let h = H::new("all").await;
    let t = std::time::Instant::now();
    let o = h.run(
        NIGHT,
        &[("FAKE_EMERGE_HANG", "1"), ("PATRONUS_AU_STALL_SECS", "2")],
    );
    assert!(
        t.elapsed().as_secs() < 120,
        "the stall detector must end a hung emerge"
    );
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    h.assert_consistent("0.3.1");
    assert_eq!(h.status().await.last_result, "rolled-back");
    let log = std::fs::read_dir(h.root.join("var/log/patronus-autoupdate"))
        .unwrap()
        .flatten()
        .next()
        .unwrap()
        .path();
    assert!(std::fs::read_to_string(log)
        .unwrap()
        .contains("stall detector"));
}

#[tokio::test]
async fn a_clean_emerge_failure_changes_nothing() {
    let h = H::new("all").await;
    h.run(NIGHT, &[("FAKE_EMERGE_FAIL", "1")]);
    h.assert_consistent("0.3.1");
    assert_eq!(h.status().await.last_result, "failed");
    assert!(!h.calls().contains("--usepkgonly"), "nothing to undo");
}

#[tokio::test]
async fn a_leftover_lock_file_is_not_a_stale_lock_but_a_held_one_is_respected() {
    let h = H::new("all").await;
    // a lock FILE from a dead run: flock died with the process, so it means nothing
    std::fs::create_dir_all(h.root.join("run/lock")).unwrap();
    std::fs::write(h.root.join("run/lock/patronus-autoupdate.lock"), "99999").unwrap();
    let o = h.run(NIGHT, &[]);
    assert!(o.status.success(), "{}", text(&o));
    h.assert_consistent("0.4.0");
    // a really held lock
    let h = H::new("all").await;
    std::fs::create_dir_all(h.root.join("run/lock")).unwrap();
    let f = std::fs::File::create(h.root.join("run/lock/patronus-autoupdate.lock")).unwrap();
    f.try_lock().unwrap(); // flock(2), held until `f` is dropped at the end of the test
    let _held = f;
    h.run(NIGHT, &[]);
    assert_eq!(h.calls(), "");
}

/// Kill the engine at `at`, run again at 09:00 (any hour: recovery does not wait for the window).
async fn power_cut(at: &str, extra: &[(&str, &str)]) -> H {
    let h = H::new("all").await;
    let mut env: Vec<(&str, &str)> = vec![("FAKE_DIE_AT", at)];
    env.extend_from_slice(extra);
    let o = h.run(NIGHT, &env);
    assert!(
        killed(&o),
        "the engine should have been killed at {at}: {} / {:?}",
        text(&o),
        o.status
    );
    assert!(h.fake.join("died").exists());
    h
}

#[tokio::test]
async fn power_cut_before_the_install_leaves_the_machine_alone_and_retries_in_the_window() {
    for at in ["sync", "snapshot", "quickpkg", "emerge_start"] {
        let h = power_cut(at, &[]).await;
        // the machine is untouched whatever was killed
        h.assert_consistent_but_journal("0.3.1", at);
        let o = h.run("2026-12-24 09:00", &[]);
        assert!(o.status.code().is_some(), "{at}: {}", text(&o));
        h.assert_consistent("0.3.1");
        let st = h.status().await;
        assert!(st.message.contains("interrupted"), "{at}: {st:?}");
        // the night is still open: the next trigger inside the window updates
        let o = h.run(NIGHT2, &[]);
        assert!(o.status.success(), "{at}: {}", text(&o));
        h.assert_consistent("0.4.0");
    }
}

impl H {
    /// Before the recovery run: installed set is the old version only.
    fn assert_consistent_but_journal(&self, want: &str, at: &str) {
        assert_eq!(
            self.installed(),
            vec![format!("patronus-{want}")],
            "{at}: package database"
        );
        assert_eq!(self.program(), want, "{at}: program file");
    }
}

#[tokio::test]
async fn power_cut_in_the_middle_of_the_merge_is_rolled_back() {
    let h = power_cut("emerge_mid", &[]).await;
    // what the kill left: a merge directory and both a new partial file and the old vdb entry
    assert!(
        h.installed().iter().any(|n| n.starts_with("-MERGING-")),
        "{:?}",
        h.installed()
    );
    assert!(h.journal());
    let o = h.run("2026-12-24 09:00", &[]);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    h.assert_consistent("0.3.1");
    let st = h.status().await;
    assert_eq!(st.last_result, "rolled-back", "{st:?}");
    assert!(st.message.contains("interrupted"), "{}", st.message);
    assert!(h.calls().contains("--usepkgonly"));
}

#[tokio::test]
async fn power_cut_after_the_merge_is_verified_and_kept() {
    for at in ["emerge_done", "restart", "health"] {
        let h = power_cut(at, &[]).await;
        assert!(h.journal(), "{at}");
        let o = h.run("2026-12-24 09:00", &[]);
        assert!(o.status.success(), "{at}: {}", text(&o));
        h.assert_consistent("0.4.0");
        assert_eq!(h.status().await.last_result, "updated", "{at}");
    }
}

#[tokio::test]
async fn power_cut_after_the_merge_with_a_broken_version_is_rolled_back_on_recovery() {
    let h = power_cut("emerge_done", &[("FAKE_BROKEN", "0.4.0")]).await;
    h.set(&[]).await;
    let o = h.run("2026-12-24 09:00", &[("FAKE_BROKEN", "0.4.0")]);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    h.assert_consistent("0.3.1");
    assert_eq!(h.status().await.last_result, "rolled-back");
}

#[tokio::test]
async fn power_cut_during_the_rollback_itself_is_finished_by_the_next_run() {
    let h = H::new("all").await;
    let o = h.run(
        NIGHT,
        &[("FAKE_BROKEN", "0.4.0"), ("FAKE_DIE_AT", "rollback_emerge")],
    );
    assert!(killed(&o), "{}", text(&o));
    assert!(h.journal());
    let o = h.run("2026-12-24 09:00", &[("FAKE_BROKEN", "0.4.0")]);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    h.assert_consistent("0.3.1");
    assert_eq!(h.status().await.last_result, "rolled-back");
}

#[tokio::test]
async fn power_cut_while_the_other_packages_update_keeps_patronus() {
    let h = power_cut("world", &[]).await;
    let o = h.run("2026-12-24 09:00", &[]);
    assert!(o.status.success(), "{}", text(&o));
    h.assert_consistent("0.4.0");
    let st = h.status().await;
    assert_eq!(st.last_result, "updated");
    assert!(st.message.contains("interrupted"), "{}", st.message);
}

#[tokio::test]
async fn plan_and_status_change_nothing() {
    let h = H::new("all").await;
    let o = h.engine(NIGHT, &[], "plan");
    assert!(o.status.success(), "{}", text(&o));
    let j: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(j["would_install"], "0.4.0");
    assert_eq!(j["schedule"], "go");
    let o = h.engine(NIGHT, &[], "status");
    assert!(o.status.success());
    assert_eq!(h.calls(), "", "plan/status run no command");
    let _ = Path::new("");
}

// ------------------------------------------------------------------------------------------------
// safe-swap mode (HA redesign 2.2.G; `update.safe_swap`, OFF by default): prove the replacement first,
// keep the old version's files outside Portage, a router without ZFS is updated too, a failed
// self-test goes back, and when nothing can put the old version back the boot environment is selected.
// ------------------------------------------------------------------------------------------------

impl H {
    fn no_zfs(&self) {
        std::fs::write(self.root.join("proc/mounts"), "/dev/sda1 / ext4 rw 0 0\n").unwrap();
    }

    fn call_lines(&self) -> Vec<String> {
        self.calls().lines().map(str::to_string).collect()
    }

    fn pos(&self, needle: &str) -> Option<usize> {
        self.call_lines().iter().position(|l| l.contains(needle))
    }

    fn file(&self, rel: &str) -> bool {
        self.root.join(rel).exists()
    }
}

#[tokio::test]
async fn without_safe_swap_a_router_without_zfs_is_still_not_updated() {
    let h = H::new("all").await;
    h.no_zfs();
    let o = h.run(NIGHT, &[]);
    assert!(o.status.code().is_some(), "{}", text(&o));
    h.assert_consistent("0.3.1");
    let st = h.status().await;
    assert_eq!(st.last_result, "skipped", "{st:?}");
    assert!(st.message.contains("not ZFS"), "{}", st.message);
    assert!(
        !h.calls().contains("fetchonly") && !h.calls().contains("quickpkg"),
        "default off: nothing runs: {}",
        h.calls()
    );
}

#[tokio::test]
async fn safe_swap_updates_a_router_without_zfs_proves_first_and_keeps_the_files() {
    let h = H::new("all").await;
    h.no_zfs();
    h.set(&[("update.safe_swap", "on")]).await;
    let o = h.run(NIGHT, &[]);
    assert!(o.status.success(), "{}", text(&o));
    h.assert_consistent("0.4.0");
    assert_eq!(h.status().await.last_result, "updated");
    let (fetch, pretend) = (
        h.pos("--fetchonly")
            .expect("the binary package is fetched first"),
        h.pos("--pretend").expect("installability is proven"),
    );
    assert!(fetch < pretend, "fetch, then pretend: {:?}", h.call_lines());
    let merge = h
        .call_lines()
        .iter()
        .rposition(|l| {
            l.contains("=net-firewall/patronus-0.4.0")
                && !l.contains("--pretend")
                && !l.contains("--fetchonly")
        })
        .unwrap();
    assert!(
        pretend < merge,
        "the proof comes before the merge: {:?} {merge:?}",
        h.call_lines()
    );
    assert!(
        h.call_lines()[merge].contains("--usepkgonly"),
        "the proven binary is what is merged"
    );
    assert!(
        !h.calls().contains("snapshot"),
        "no boot environment on this machine"
    );
    let kept = h.root.join("var/lib/patronus/autoupdate/rollback");
    for f in ["files.tar", "vdb.tar", "KEPT.json"] {
        assert!(kept.join(f).exists(), "{f} kept");
    }
}

#[tokio::test]
async fn a_replacement_that_cannot_be_installed_is_found_before_the_old_version_is_touched() {
    for (var, why) in [
        ("FAKE_PROVE_FAIL", "not proven installable"),
        ("FAKE_FETCH_FAIL", "no binary package"),
    ] {
        let h = H::new("all").await;
        h.set(&[("update.safe_swap", "on")]).await;
        let o = h.run(NIGHT, &[(var, "1")]);
        assert!(
            o.status.code().is_some() && !killed(&o),
            "{var}: {}",
            text(&o)
        );
        h.assert_consistent("0.3.1");
        let st = h.status().await;
        assert_eq!(st.last_result, "failed", "{var}: {st:?}");
        assert!(
            st.message.contains(why) || st.message.contains("could not be fetched"),
            "{var}: {}",
            st.message
        );
        let merged = h.call_lines().iter().any(|l| {
            l.contains("=net-firewall/patronus-0.4.0")
                && !l.contains("--pretend")
                && !l.contains("--fetchonly")
        });
        assert!(
            !merged,
            "{var}: the old version must not be touched: {:?}",
            h.call_lines()
        );
        assert!(!h.file("usr/bin/patronus-extra-0.4.0"));
    }
}

#[tokio::test]
async fn a_power_cut_in_the_merge_is_undone_from_the_kept_files_when_portage_cannot_reinstall() {
    let h = H::new("all").await;
    h.no_zfs();
    h.set(&[("update.safe_swap", "on")]).await;
    let o = h.run(NIGHT, &[("FAKE_DIE_AT", "emerge_mid")]);
    assert!(killed(&o), "{}", text(&o));
    // what the cut left: a half-replaced program, a file only 0.4.0 has, a merge directory
    assert_eq!(h.program(), "partial");
    assert!(h.file("usr/bin/patronus-extra-0.4.0"));
    assert!(h.installed().iter().any(|n| n.starts_with("-MERGING-")));
    // Portage refuses the old package (the Dec 24 failure); the kept files do not need Portage
    let o = h.run("2026-12-24 09:00", &[("FAKE_REINSTALL_FAIL", "1")]);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    h.assert_consistent("0.3.1");
    assert!(
        !h.file("usr/bin/patronus-extra-0.4.0"),
        "a file of the new version is gone"
    );
    assert!(h
        .root
        .join("var/db/pkg/net-firewall/patronus-0.3.1/CONTENTS")
        .exists());
    let st = h.status().await;
    assert_eq!(st.last_result, "rolled-back", "{st:?}");
    assert!(st.message.contains("kept files"), "{}", st.message);
}

#[tokio::test]
async fn a_power_cut_in_the_merge_leaves_no_file_of_the_new_version_when_portage_reinstalls() {
    let h = H::new("all").await;
    h.no_zfs();
    h.set(&[("update.safe_swap", "on")]).await;
    let o = h.run(NIGHT, &[("FAKE_DIE_AT", "emerge_mid")]);
    assert!(killed(&o), "{}", text(&o));
    assert!(h.file("usr/bin/patronus-extra-0.4.0"));
    // Portage can reinstall the old package, but its record of the cut merge is gone with the leftover directory
    let o = h.run("2026-12-24 09:00", &[]);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    h.assert_consistent("0.3.1");
    assert!(
        !h.file("usr/bin/patronus-extra-0.4.0"),
        "a file only the new version has is removed"
    );
}

#[tokio::test]
async fn when_nothing_can_put_the_old_version_back_the_boot_environment_is_selected_and_the_machine_restarts(
) {
    let h = H::new("all").await;
    h.set(&[("update.safe_swap", "on")]).await;
    let o = h.run(NIGHT, &[("FAKE_DIE_AT", "emerge_mid")]);
    assert!(killed(&o), "{}", text(&o));
    // the kept files are damaged too
    let kept = h
        .root
        .join("var/lib/patronus/autoupdate/rollback/files.tar");
    std::fs::write(&kept, "damaged").unwrap();
    let o = h.run("2026-12-24 09:00", &[("FAKE_REINSTALL_FAIL", "1")]);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    let st = h.status().await;
    assert_eq!(st.last_result, "failed", "{st:?}");
    let be = std::fs::read_to_string(h.fake.join("be-rollbacks")).unwrap_or_default();
    assert!(
        be.contains("rollback pre-upgrade-autoupdate-"),
        "the boot environment taken before the update is selected: {be:?}"
    );
    assert!(
        h.fake.join("reboots").exists(),
        "the machine restarts into it"
    );
    assert!(st.message.contains("restarts now"), "{}", st.message);
}

#[tokio::test]
async fn without_safe_swap_a_failed_rollback_never_reboots() {
    let h = H::new("all").await;
    let o = h.run(NIGHT, &[("FAKE_DIE_AT", "emerge_mid")]);
    assert!(killed(&o), "{}", text(&o));
    let o = h.run("2026-12-24 09:00", &[("FAKE_REINSTALL_FAIL", "1")]);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    assert_eq!(h.status().await.last_result, "failed");
    assert!(
        !h.fake.join("reboots").exists(),
        "nothing is rebooted by itself unless safe-swap is on"
    );
    assert!(!h.fake.join("be-rollbacks").exists());
}

/// A build without the `ha` feature (the small router) has no standby self-test: the updater neither waits for nor
/// fails on one, even when the store carries the sync settings of a bigger build.
#[cfg(not(feature = "ha"))]
#[tokio::test]
async fn without_the_ha_feature_there_is_no_self_test_to_fail_the_update() {
    let h = H::new("all").await;
    h.set(&[("update.safe_swap", "on")]).await;
    let st = ConfigStore::open(&h.db).await.unwrap();
    patronus_network::lan::set_setting(&st, "ha.cfgsync.accept", "1")
        .await
        .unwrap();
    patronus_network::lan::set_setting(&st, "ha.cfgsync.v2", "1")
        .await
        .unwrap();
    drop(st);
    let o = h.run(NIGHT, &[("PATRONUS_SELFTEST_MIN_FREE_MB", "999999999")]);
    assert!(o.status.success(), "{}", text(&o));
    h.assert_consistent("0.4.0");
}

#[cfg(feature = "ha")]
#[tokio::test]
async fn a_failed_standby_self_test_after_the_update_goes_back() {
    let h = H::new("all").await;
    h.set(&[("update.safe_swap", "on")]).await;
    let st = ConfigStore::open(&h.db).await.unwrap();
    patronus_network::lan::set_setting(&st, "ha.cfgsync.accept", "1")
        .await
        .unwrap();
    patronus_network::lan::set_setting(&st, "ha.cfgsync.v2", "1")
        .await
        .unwrap();
    drop(st);
    // the node thinks it has no room: its required disk check fails after the install
    let o = h.run(NIGHT, &[("PATRONUS_SELFTEST_MIN_FREE_MB", "999999999")]);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    h.assert_consistent("0.3.1");
    let s = h.status().await;
    assert_eq!(s.last_result, "rolled-back", "{s:?}");
    assert!(s.message.contains("standby self-test"), "{}", s.message);
    // and a node whose self-test is green keeps the update
    let h = H::new("all").await;
    h.set(&[("update.safe_swap", "on")]).await;
    let st = ConfigStore::open(&h.db).await.unwrap();
    patronus_network::lan::set_setting(&st, "ha.cfgsync.accept", "1")
        .await
        .unwrap();
    patronus_network::lan::set_setting(&st, "ha.cfgsync.v2", "1")
        .await
        .unwrap();
    drop(st);
    let o = h.run(NIGHT, &[("PATRONUS_SELFTEST_MIN_FREE_MB", "1")]);
    assert!(o.status.success(), "{}", text(&o));
    h.assert_consistent("0.4.0");
}
