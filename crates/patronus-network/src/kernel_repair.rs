//! Is the newest installed kernel really startable, and if not, make it so. ONE implementation for the manual
//! `patronus update` (its apply script calls `patronus autoupdate kernel-check --repair`) and the unattended
//! `autoupdate` engine.
//!
//! Why it exists: Portage merges `sys-kernel/gentoo-kernel-bin` BEFORE `sys-fs/zfs` (the module for that kernel). The kernel's
//! dracut hook then fails ("Failed to find module zfs"), the package is recorded as installed, /boot has no initramfs
//! (sometimes no image either), the rest of the plan (virtual/dist-kernel, zfs) is not merged, and no later update repairs it
//! because Portage thinks the kernel is done. Found on kingscross-alpha 2026-12-29.
//!
//! What "startable" means for the newest installed kernel package `R` (the release string in its /lib/modules entry):
//! * `/boot/vmlinuz-R` exists and is not empty,
//! * `/boot/initramfs-R.img` exists and is not empty, and (when `lsinitrd` exists) holds the module of the root file system
//!   (zfs, xfs, ext4, btrfs: whichever of them is a module of that kernel),
//! * `/lib/modules/R/modules.dep` exists,
//! * the boot menu has an entry for it (`/boot/grub/grub.cfg` names `vmlinuz-R`).
//!
//! Repair, in this order: merge the rest of the plan again (the caller's emerge, now that the zfs build for the kernel can
//! be made), `emerge --config` of the kernel package (it runs the install hooks again), the boot entry hook.

use crate::autoupdate::{Out, Paths, RunOpts, Runner};
use std::path::Path;

/// Kernel packages that bring a kernel with their own /lib/modules entry.
const KERNEL_CATEGORY: &str = "sys-kernel";
const KERNEL_PREFIXES: [&str; 3] = ["gentoo-kernel-bin-", "gentoo-kernel-", "vanilla-kernel-"];

/// The newest installed kernel package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    /// release string as `uname -r` prints it
    pub release: String,
    /// `=sys-kernel/gentoo-kernel-bin-6.18.71_p1:6.18.71_p1`
    pub atom: String,
}

fn release_key(v: &str) -> Vec<(u8, u64, String)> {
    v.split(['.', '-', '+', '_'])
        .map(|p| match p.parse::<u64>() {
            Ok(n) => (1, n, String::new()),
            Err(_) => (0, 0, p.to_string()),
        })
        .collect()
}

/// Newest installed kernel package (from the package database: its CONTENTS name the /lib/modules directory it owns).
pub fn newest_installed(paths: &Paths) -> Option<Installed> {
    let mut best: Option<Installed> = None;
    for e in std::fs::read_dir(paths.vdb.join(KERNEL_CATEGORY))
        .ok()?
        .flatten()
    {
        let name = e.file_name().to_string_lossy().into_owned();
        // `gentoo-kernel-bin-6.1-r1` also starts with `gentoo-kernel-`: take the longest matching prefix only
        let Some(prefix) = KERNEL_PREFIXES
            .iter()
            .filter(|p| name.starts_with(**p))
            .max_by_key(|p| p.len())
        else {
            continue;
        };
        let pv = &name[prefix.len()..];
        if !pv.starts_with(|c: char| c.is_ascii_digit()) {
            continue; // gentoo-kernel-bin-*: `gentoo-kernel-config`, `-sources` style names
        }
        let Ok(contents) = std::fs::read_to_string(e.path().join("CONTENTS")) else {
            continue;
        };
        let release = contents.lines().find_map(|l| {
            let r = l.strip_prefix("dir /lib/modules/")?;
            (!r.contains('/') && !r.is_empty()).then(|| r.trim().to_string())
        });
        let Some(release) = release else { continue };
        let slot = std::fs::read_to_string(e.path().join("SLOT"))
            .map(|s| s.trim().split('/').next().unwrap_or("").to_string())
            .unwrap_or_default();
        let atom = if slot.is_empty() {
            format!("={KERNEL_CATEGORY}/{name}")
        } else {
            format!("={KERNEL_CATEGORY}/{name}:{slot}")
        };
        if best
            .as_ref()
            .is_none_or(|b| release_key(&release) > release_key(&b.release))
        {
            best = Some(Installed { release, atom });
        }
    }
    best
}

/// File system type of `/` from the contents of /proc/mounts.
pub fn root_fstype(mounts: &str) -> Option<String> {
    mounts
        .lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let (_dev, mp, ty) = (f.next()?, f.next()?, f.next()?);
            (mp == "/").then(|| ty.to_string())
        })
        .next_back()
}

fn non_empty(p: &Path) -> bool {
    std::fs::metadata(p)
        .map(|m| m.is_file() && m.len() > 0)
        .unwrap_or(false)
}

/// Is there a module `<name>.ko[.gz|.xz|.zst]` anywhere below `dir`?
fn has_module(dir: &Path, name: &str) -> bool {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return false;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            if has_module(&p, name) {
                return true;
            }
        } else if let Some(f) = p.file_name().and_then(|f| f.to_str()) {
            if f == format!("{name}.ko") || f.starts_with(&format!("{name}.ko.")) {
                return true;
            }
        }
    }
    false
}

/// The kernel module a file system type needs in the initramfs.
fn fs_module(fstype: &str) -> Option<&'static str> {
    match fstype {
        "zfs" => Some("zfs"),
        "xfs" => Some("xfs"),
        "ext4" | "ext3" | "ext2" => Some("ext4"),
        "btrfs" => Some("btrfs"),
        _ => None,
    }
}

/// `$1` = initramfs, `$2` = module name. rc 0: listed, 1: not in it, 127: no lsinitrd (not checked).
const INITRD_HAS: &str = r#"command -v lsinitrd >/dev/null 2>&1 || exit 127; lsinitrd "$1" 2>/dev/null | grep -Eq "(^|[ /])$2\.ko(\.[a-z0-9]+)?\$""#;

/// What is wrong with the kernel `k` (empty = startable). `lsinitrd` output is used when the program exists.
pub fn problems(paths: &Paths, runner: &dyn Runner, k: &Installed, deep: bool) -> Vec<String> {
    let r = &k.release;
    let mut v = Vec::new();
    let boot = &paths.boot;
    if !non_empty(&boot.join(format!("vmlinuz-{r}"))) {
        v.push(format!("/boot/vmlinuz-{r} is missing"));
    }
    let moddir = paths.modules.join(r);
    if !moddir.join("modules.dep").exists() {
        v.push(format!("/lib/modules/{r} has no modules.dep"));
    }
    let initrd = boot.join(format!("initramfs-{r}.img"));
    if !non_empty(&initrd) {
        v.push(format!("/boot/initramfs-{r}.img is missing"));
    } else {
        let mounts = std::fs::read_to_string(&paths.mounts).unwrap_or_default();
        // reading the whole initramfs takes a minute on a small router: only for a kernel that has not been started yet
        if let Some(m) = root_fstype(&mounts)
            .as_deref()
            .and_then(fs_module)
            .filter(|_| deep)
        {
            // a module of the kernel: the initramfs must carry it. zfs is never built in: without its module for this kernel
            // the root pool cannot be imported.
            let built_in = m != "zfs" && !has_module(&moddir, m);
            if m == "zfs" && !has_module(&moddir, "zfs") {
                v.push(format!(
                    "kernel {r} has no zfs module (the root file system is ZFS)"
                ));
            } else if !built_in {
                // the listing has thousands of lines and the runner keeps the last 400: grep inside the shell
                let o = runner.run(
                    &["sh", "-c", INITRD_HAS, "sh", &initrd.to_string_lossy(), m],
                    &RunOpts::default(),
                );
                if o.rc == 1 {
                    v.push(format!(
                        "the initramfs of {r} lacks the {m} module of the root file system"
                    ));
                }
            }
        }
    }
    // the boot menu (GRUB; a machine without grub.cfg has no menu to check)
    let cfg = boot.join("grub/grub.cfg");
    if cfg.exists() {
        let t = std::fs::read_to_string(&cfg).unwrap_or_default();
        // grub-mkconfig names the file (vmlinuz-R), the boot-environment menu of a ZFS install names the kernel ("[kernel R]")
        if !t.contains(r.as_str()) {
            v.push(format!("the boot menu has no entry for {r}"));
        }
    }
    v
}

/// The outcome of a check or repair, in words the operator reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kernel {
    /// no kernel package is installed (embedded image, container)
    None,
    /// the newest installed kernel is the running one and startable
    Running { release: String },
    /// startable, a restart brings it
    NeedsRestart { release: String, running: String },
    /// it was not startable and now is
    Repaired { release: String, running: String },
    /// it is not startable (what is wrong); the machine keeps the old kernel
    NotStartable {
        release: String,
        problems: Vec<String>,
    },
}

impl Kernel {
    pub fn is_problem(&self) -> bool {
        matches!(self, Kernel::NotStartable { .. })
    }
    pub fn needs_restart(&self) -> bool {
        matches!(self, Kernel::NeedsRestart { .. } | Kernel::Repaired { .. })
    }
    pub fn describe(&self) -> String {
        match self {
            Kernel::None => "no kernel package is installed here".into(),
            Kernel::Running { release } => format!("kernel {release} is installed and running"),
            Kernel::NeedsRestart { release, running } => format!(
                "kernel {release} is installed, needs a restart (running {running})"
            ),
            Kernel::Repaired { release, running } => format!(
                "kernel {release} was not startable: repaired, needs a restart (running {running})"
            ),
            Kernel::NotStartable { release, problems } => format!(
                "kernel {release} is NOT startable ({}); the machine keeps its old kernel and must not be restarted for it",
                problems.join("; ")
            ),
        }
    }
}

fn running_release(paths: &Paths) -> String {
    std::fs::read_to_string(paths.proc.join("sys/kernel/osrelease"))
        .unwrap_or_default()
        .trim()
        .to_string()
}

fn classify(k: &Installed, running: &str, repaired: bool) -> Kernel {
    if k.release == running {
        Kernel::Running {
            release: k.release.clone(),
        }
    } else if repaired {
        Kernel::Repaired {
            release: k.release.clone(),
            running: running.to_string(),
        }
    } else {
        Kernel::NeedsRestart {
            release: k.release.clone(),
            running: running.to_string(),
        }
    }
}

/// Check only (nothing is changed).
pub fn check(paths: &Paths, runner: &dyn Runner) -> Kernel {
    let Some(k) = newest_installed(paths) else {
        return Kernel::None;
    };
    let running = running_release(paths);
    let p = problems(paths, runner, &k, k.release != running);
    if p.is_empty() {
        classify(&k, &running, false)
    } else {
        Kernel::NotStartable {
            release: k.release,
            problems: p,
        }
    }
}

/// Check, and when the newest kernel is not startable repair it. `rerun_plan` merges the rest of the plan again (the zfs build
/// that the failed hook needed); it is run only when something is wrong. Each step is logged through `say`.
pub fn repair(
    paths: &Paths,
    runner: &dyn Runner,
    rerun_plan: &dyn Fn() -> Out,
    say: &dyn Fn(&str),
) -> Kernel {
    let Some(k) = newest_installed(paths) else {
        return Kernel::None;
    };
    let running = running_release(paths);
    if ensure_good_service(
        paths,
        &|n| {
            patronus_core::service::ServiceManager::new()
                .enable(n)
                .map_err(|e| e.to_string())
        },
        say,
    ) {
        // the trial plan (a new kernel boots once, the known-good one stays the default) is made by the sync hook: redo it now
        if let Some(hook) = menu_hook(paths) {
            let o = runner.run(&[&hook.to_string_lossy(), &k.release], &RunOpts::default());
            say(&format!("boot menu hook for {}: rc {}", k.release, o.rc));
        }
    }
    let mut p = problems(paths, runner, &k, k.release != running);
    if p.is_empty() {
        return classify(&k, &running, false);
    }
    say(&format!(
        "kernel {} is not startable ({}): repairing",
        k.release,
        p.join("; ")
    ));
    // 1. the rest of the plan (zfs for this kernel) -- the hook of an earlier merge ran before it
    let o = rerun_plan();
    say(&format!(
        "the plan merged again: {}",
        if o.ok() {
            "done".to_string()
        } else {
            format!("rc {} ({})", o.rc, o.tail(2))
        }
    ));
    // the plan may have installed a newer kernel than the one that failed
    let k = newest_installed(paths).unwrap_or(k);
    p = problems(paths, runner, &k, k.release != running);
    if p.iter().any(|x| !x.starts_with("the boot menu")) {
        // 2. the install hooks again
        let o = runner.run(&["emerge", "--config", &k.atom], &RunOpts::default());
        say(&format!("emerge --config {}: rc {}", k.atom, o.rc));
        p = problems(paths, runner, &k, k.release != running);
    }
    if !p.is_empty() && p.iter().all(|x| x.starts_with("the boot menu")) {
        // 3. only the menu is missing: the entry hook rewrites grub.cfg
        if let Some(hook) = menu_hook(paths) {
            let o = runner.run(&[&hook.to_string_lossy(), &k.release], &RunOpts::default());
            say(&format!("boot menu hook for {}: rc {}", k.release, o.rc));
            p = problems(paths, runner, &k, k.release != running);
        }
    }
    if p.is_empty() {
        classify(&k, &running, true)
    } else {
        quarantine(paths, runner, &k, &running, say);
        Kernel::NotStartable {
            release: k.release,
            problems: p,
        }
    }
}

/// A kernel that cannot be made startable must not be the one the next start (a power cut is enough) tries first: a kernel whose
/// initramfs lacks the root file system's module panics at boot and GRUB never falls back from that. Its image and initramfs are
/// moved to /boot/not-startable/, the boot menu is rewritten without it, and the next run tries the repair again from the start
/// (`emerge --config` recreates the files).
fn quarantine(
    paths: &Paths,
    runner: &dyn Runner,
    k: &Installed,
    running: &str,
    say: &dyn Fn(&str),
) {
    let r = &k.release;
    // never the kernel that is running, never when no other kernel image is left to start, and not on a ZFS boot-environment
    // install: there a new kernel is a one-shot trial and becomes the default only after the boot marked it good
    let other_image = std::fs::read_dir(&paths.boot)
        .map(|d| {
            d.flatten().any(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.starts_with("vmlinuz-") && n != format!("vmlinuz-{r}") && !n.ends_with(".old")
            })
        })
        .unwrap_or(false);
    if r == running || !other_image || is_boot_environment(paths) {
        return;
    }
    // out of the `vmlinuz-*` names that grub-mkconfig lists (a suffix would still be a menu entry, and the newest one at that)
    let aside = paths.boot.join("not-startable");
    let mut moved = false;
    for f in [format!("vmlinuz-{r}"), format!("initramfs-{r}.img")] {
        let from = paths.boot.join(&f);
        if from.exists()
            && std::fs::create_dir_all(&aside).is_ok()
            && std::fs::rename(&from, aside.join(&f)).is_ok()
        {
            moved = true;
        }
    }
    if moved {
        say(&format!(
            "kernel {r} is kept out of the boot menu until it is startable"
        ));
        if let Some(hook) = menu_hook(paths) {
            let o = runner.run(&[&hook.to_string_lossy(), r], &RunOpts::default());
            say(&format!("boot menu rewritten without it: rc {}", o.rc));
        }
    }
}

/// A ZFS boot-environment install (`patronus-be`): its tooling owns the menu and boots a new kernel once as a trial.
fn is_boot_environment(paths: &Paths) -> bool {
    paths.root.join("etc/horcrux/be.conf").exists()
        || paths
            .root
            .join("etc/kernel/postinst.d/90-horcrux-be")
            .exists()
}

/// The boot-time service that marks the running kernel known-good (`patronus-be mark-good`). Without it `patronus-be` never boots a
/// new kernel as a one-shot trial: the newest kernel is the default at once, and one that panics is started again on every restart
/// (found in the lab: 27 panics in a row, no way back to the old kernel). Images before this change did not ship the service.
/// Enables it when its files are installed but it is not enabled; true when it did so.
pub fn ensure_good_service(
    paths: &Paths,
    enable: &dyn Fn(&str) -> Result<(), String>,
    say: &dyn Fn(&str),
) -> bool {
    if !is_boot_environment(paths) {
        return false;
    }
    const NAME: &str = "horcrux-be-good";
    let r = &paths.root;
    let (present, enabled) = if r.join("run/systemd/system").is_dir() {
        (
            r.join("usr/lib/systemd/system/horcrux-be-good.service")
                .exists()
                || r.join("etc/systemd/system/horcrux-be-good.service")
                    .exists(),
            r.join("etc/systemd/system/multi-user.target.wants/horcrux-be-good.service")
                .exists(),
        )
    } else {
        (
            r.join("etc/init.d/horcrux-be-good").exists(),
            r.join("etc/runlevels/default/horcrux-be-good").exists(),
        )
    };
    if !present || enabled {
        return false;
    }
    let res = enable(NAME);
    say(&format!(
        "known-good kernel service {NAME} was not enabled: {}",
        match &res {
            Ok(()) => "enabled now".to_string(),
            Err(e) => format!("could not enable it ({e})"),
        }
    ));
    res.is_ok()
}

/// The hook that rewrites the boot menu for a kernel version: the boot-environment hook on a ZFS install, ours otherwise.
fn menu_hook(paths: &Paths) -> Option<std::path::PathBuf> {
    let d = paths.root.join("etc/kernel/postinst.d");
    let h = if is_boot_environment(paths) {
        d.join("90-horcrux-be")
    } else {
        d.join("91-patronus-boot-entry")
    };
    h.exists().then_some(h)
}

// ------------------------------------------------------------------------------------ skipped updates

/// Packages that Portage left out of a plan because of a dependency conflict (it prints them in a warning and still exits 0:
/// that is how a masked zfs silently kept a kernel away). `pretend` is the output of `emerge --pretend --update ... @world`.
pub fn skipped_updates(pretend: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut inside = false;
    for l in pretend.lines() {
        if l.contains("have been skipped due to a dependency conflict") {
            inside = true;
            continue;
        }
        if !inside {
            continue;
        }
        if l.starts_with(char::is_whitespace) || l.trim().is_empty() {
            continue; // the conflict's explanation
        }
        // `sys-kernel/gentoo-kernel-bin:6.18.71_p1::gentoo` ...
        let first = l.split_whitespace().next().unwrap_or("");
        let atom = first.split("::").next().unwrap_or("");
        let cp = atom.split(':').next().unwrap_or("");
        let looks_like_package = cp.contains('/')
            && cp
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "/+_.-".contains(c));
        if looks_like_package {
            let cp = cp.to_string();
            if !out.contains(&cp) {
                out.push(cp);
            }
        } else {
            inside = false; // the next section (`NOTE:`, `!!!`)
        }
    }
    out
}

/// A kernel package that is skipped or an update that Portage left out, as a problem for the operator. Empty = none.
pub fn skipped_report(skipped: &[String]) -> Option<String> {
    if skipped.is_empty() {
        return None;
    }
    let kernel = skipped.iter().any(|s| s.starts_with("sys-kernel/"));
    Some(format!(
        "{} skipped by Portage because of a dependency conflict: {}{}",
        if kernel {
            "a KERNEL update was"
        } else {
            "updates were"
        },
        skipped.join(", "),
        if kernel {
            " (the machine stays on the old kernel)"
        } else {
            ""
        }
    ))
}

/// `emerge --pretend` of the same update the engine runs: what it would still do or skip.
pub fn pretend_world(runner: &dyn Runner, stall: Option<std::time::Duration>) -> Out {
    runner.run(
        &[
            "emerge",
            "--pretend",
            "--ask=n",
            "--color=n",
            "--nospinner",
            "--getbinpkg",
            "--usepkg",
            "--update",
            "--changed-use",
            "--newuse",
            "--deep",
            "--with-bdeps=y",
            "@world",
        ],
        &RunOpts {
            stall,
            ..Default::default()
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct Fake {
        calls: Mutex<Vec<String>>,
        lsinitrd: String,
    }
    impl Runner for Fake {
        fn run(&self, a: &[&str], _o: &RunOpts) -> Out {
            self.calls.lock().unwrap().push(a.join(" "));
            match a[0] {
                // the initramfs probe: empty listing = no lsinitrd (127), else whether the module is in it
                "sh" if a.len() == 6 => Out {
                    rc: if self.lsinitrd.is_empty() {
                        127
                    } else if self.lsinitrd.contains(&format!("{}.ko", a[5])) {
                        0
                    } else {
                        1
                    },
                    text: String::new(),
                },
                _ => Out {
                    rc: 0,
                    text: String::new(),
                },
            }
        }
    }

    fn setup(root: &Path, fs: &str) -> Paths {
        let mut p = Paths::under(root);
        let pk = p.vdb.join("sys-kernel/gentoo-kernel-bin-6.18.71_p1");
        std::fs::create_dir_all(&pk).unwrap();
        std::fs::write(
            pk.join("CONTENTS"),
            "dir /lib/modules\ndir /lib/modules/6.18.71-p1-gentoo-dist-bin\nobj /lib/modules/6.18.71-p1-gentoo-dist-bin/modules.dep d 1\n",
        )
        .unwrap();
        std::fs::write(pk.join("SLOT"), "6.18.71_p1\n").unwrap();
        std::fs::create_dir_all(&p.boot).unwrap();
        let old = p.vdb.join("sys-kernel/gentoo-kernel-bin-6.18.65");
        std::fs::create_dir_all(&old).unwrap();
        std::fs::write(
            old.join("CONTENTS"),
            "dir /lib/modules/6.18.65-gentoo-dist-bin\n",
        )
        .unwrap();
        std::fs::create_dir_all(p.proc.join("sys/kernel")).unwrap();
        std::fs::write(
            p.proc.join("sys/kernel/osrelease"),
            "6.18.65-gentoo-dist-bin\n",
        )
        .unwrap();
        std::fs::write(&p.mounts, format!("rpool/ROOT/x / {fs} rw 0 0\n")).unwrap();
        p.modules = root.join("lib/modules");
        p
    }

    fn make_complete(p: &Paths, fs_mod: Option<&str>) {
        let r = "6.18.71-p1-gentoo-dist-bin";
        let md = p.modules.join(r);
        std::fs::create_dir_all(md.join("extra")).unwrap();
        std::fs::write(md.join("modules.dep"), "x").unwrap();
        if let Some(m) = fs_mod {
            std::fs::write(md.join(format!("extra/{m}.ko")), "x").unwrap();
        }
        std::fs::write(p.boot.join(format!("vmlinuz-{r}")), "k").unwrap();
        std::fs::write(p.boot.join(format!("initramfs-{r}.img")), "i").unwrap();
        std::fs::create_dir_all(p.boot.join("grub")).unwrap();
        std::fs::write(
            p.boot.join("grub/grub.cfg"),
            format!("linux /vmlinuz-{r}\n"),
        )
        .unwrap();
    }

    #[test]
    fn newest_kernel_package_is_found_with_its_release_and_slot() {
        let d = tempfile::tempdir().unwrap();
        let p = setup(d.path(), "xfs");
        let k = newest_installed(&p).unwrap();
        assert_eq!(k.release, "6.18.71-p1-gentoo-dist-bin");
        assert_eq!(
            k.atom,
            "=sys-kernel/gentoo-kernel-bin-6.18.71_p1:6.18.71_p1"
        );
    }

    #[test]
    fn the_kernel_of_a_failed_hook_is_not_startable_and_a_whole_one_is() {
        let d = tempfile::tempdir().unwrap();
        let p = setup(d.path(), "zfs");
        let f = Fake {
            calls: Mutex::new(vec![]),
            lsinitrd: "-rw-r--r-- 1 root root 5 x lib/modules/6.18.71/extra/zfs.ko\n".into(),
        };
        let c = check(&p, &f);
        match &c {
            Kernel::NotStartable { problems, .. } => {
                assert!(
                    problems.iter().any(|x| x.contains("vmlinuz")),
                    "{problems:?}"
                );
                assert!(
                    problems.iter().any(|x| x.contains("initramfs")),
                    "{problems:?}"
                );
            }
            o => panic!("{o:?}"),
        }
        assert!(c.describe().contains("NOT startable") && c.is_problem());
        make_complete(&p, Some("zfs"));
        let c = check(&p, &f);
        assert!(matches!(c, Kernel::NeedsRestart { .. }), "{c:?}");
        assert!(c.describe().contains("installed, needs a restart"));
    }

    #[test]
    fn an_initramfs_without_the_root_modules_is_not_startable() {
        let d = tempfile::tempdir().unwrap();
        let p = setup(d.path(), "zfs");
        make_complete(&p, Some("zfs"));
        let f = Fake {
            calls: Mutex::new(vec![]),
            lsinitrd: "-rw-r--r-- 1 root root 5 x usr/bin/dracut\n".into(),
        };
        let c = check(&p, &f);
        assert!(
            matches!(&c, Kernel::NotStartable { problems, .. } if problems[0].contains("lacks the zfs module")),
            "{c:?}"
        );
        // a kernel with no zfs module at all while root is on ZFS
        std::fs::remove_file(p.modules.join("6.18.71-p1-gentoo-dist-bin/extra/zfs.ko")).unwrap();
        let c = check(&p, &f);
        assert!(
            matches!(&c, Kernel::NotStartable { problems, .. } if problems[0].contains("has no zfs module")),
            "{c:?}"
        );
    }

    #[test]
    fn xfs_root_with_a_built_in_xfs_needs_nothing_in_the_initramfs() {
        let d = tempfile::tempdir().unwrap();
        let p = setup(d.path(), "xfs");
        make_complete(&p, None);
        let f = Fake {
            calls: Mutex::new(vec![]),
            lsinitrd: "usr/bin/dracut\n".into(),
        };
        assert!(matches!(check(&p, &f), Kernel::NeedsRestart { .. }));
        // xfs as a module: the initramfs must hold it
        std::fs::write(
            p.modules.join("6.18.71-p1-gentoo-dist-bin/extra/xfs.ko"),
            "x",
        )
        .unwrap();
        assert!(check(&p, &f).is_problem());
    }

    #[test]
    fn a_missing_boot_menu_entry_is_repaired_by_the_hook() {
        let d = tempfile::tempdir().unwrap();
        let p = setup(d.path(), "xfs");
        make_complete(&p, None);
        std::fs::write(p.boot.join("grub/grub.cfg"), "linux /vmlinuz-6.18.65\n").unwrap();
        let hook = p.root.join("etc/kernel/postinst.d");
        std::fs::create_dir_all(&hook).unwrap();
        let cfg = p.boot.join("grub/grub.cfg");
        let script = hook.join("91-patronus-boot-entry");
        std::fs::write(
            &script,
            format!("#!/bin/sh\necho linux /vmlinuz-$1 >> {}\n", cfg.display()),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        struct Sys;
        impl Runner for Sys {
            fn run(&self, a: &[&str], _o: &RunOpts) -> Out {
                if a[0] == "sh" && a.len() == 6 {
                    return Out {
                        rc: 127,
                        text: String::new(),
                    };
                }
                let o = std::process::Command::new(a[0])
                    .args(&a[1..])
                    .output()
                    .unwrap();
                Out {
                    rc: o.status.code().unwrap_or(-1),
                    text: String::from_utf8_lossy(&o.stdout).into(),
                }
            }
        }
        let ran = Mutex::new(0);
        let k = repair(
            &p,
            &Sys,
            &|| {
                *ran.lock().unwrap() += 1;
                Out::default()
            },
            &|_| {},
        );
        // `Out::default()` has rc 0
        assert!(matches!(k, Kernel::Repaired { .. }), "{k:?}");
        assert!(k.describe().contains("not startable: repaired"));
        assert_eq!(*ran.lock().unwrap(), 1);
    }

    #[test]
    fn an_unrepairable_kernel_is_kept_out_of_the_boot_menu() {
        let d = tempfile::tempdir().unwrap();
        let p = setup(d.path(), "zfs");
        make_complete(&p, Some("zfs"));
        // image present, initramfs without the zfs module, and nothing can repair it
        let f = Fake {
            calls: Mutex::new(vec![]),
            lsinitrd: "usr/bin/dracut\n".into(),
        };
        let r = "6.18.71-p1-gentoo-dist-bin";
        // the only image there is: never taken away (the machine would have nothing to start)
        let k = repair(&p, &f, &Out::default, &|_| {});
        assert!(k.is_problem(), "{k:?}");
        assert!(p.boot.join(format!("vmlinuz-{r}")).exists());
        // an older kernel is there to start: the bad one goes out of the menu
        std::fs::write(p.boot.join("vmlinuz-6.18.65-gentoo-dist-bin"), "old").unwrap();
        let k = repair(&p, &f, &Out::default, &|_| {});
        assert!(k.is_problem(), "{k:?}");
        assert!(!p.boot.join(format!("vmlinuz-{r}")).exists());
        assert!(p.boot.join(format!("not-startable/vmlinuz-{r}")).exists());
        assert!(p.boot.join("vmlinuz-6.18.65-gentoo-dist-bin").exists());
        // the next check sees the files missing again (so the repair starts from the beginning)
        assert!(check(&p, &f).is_problem());
    }

    #[test]
    fn a_boot_environment_install_gets_its_known_good_service_enabled() {
        let d = tempfile::tempdir().unwrap();
        let p = setup(d.path(), "zfs");
        let calls = Mutex::new(Vec::<String>::new());
        let enable = |n: &str| -> Result<(), String> {
            calls.lock().unwrap().push(n.to_string());
            Ok(())
        };
        // not a boot-environment install: nothing to do
        assert!(!ensure_good_service(&p, &enable, &|_| {}));
        std::fs::create_dir_all(p.root.join("etc/horcrux")).unwrap();
        std::fs::write(p.root.join("etc/horcrux/be.conf"), "").unwrap();
        // the files are not installed (an image before this change): nothing to enable
        assert!(!ensure_good_service(&p, &enable, &|_| {}));
        std::fs::create_dir_all(p.root.join("etc/init.d")).unwrap();
        std::fs::write(p.root.join("etc/init.d/horcrux-be-good"), "").unwrap();
        assert!(ensure_good_service(&p, &enable, &|_| {}));
        assert_eq!(*calls.lock().unwrap(), vec!["horcrux-be-good".to_string()]);
        // an enable that fails is not reported as done
        assert!(!ensure_good_service(
            &p,
            &|_| Err("no rc-update".into()),
            &|_| {}
        ));
        // already enabled
        std::fs::create_dir_all(p.root.join("etc/runlevels/default")).unwrap();
        std::fs::write(p.root.join("etc/runlevels/default/horcrux-be-good"), "").unwrap();
        assert!(!ensure_good_service(&p, &enable, &|_| {}));
        assert_eq!(calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn the_running_kernel_and_a_boot_environment_kernel_are_never_moved() {
        let d = tempfile::tempdir().unwrap();
        let p = setup(d.path(), "zfs");
        make_complete(&p, Some("zfs"));
        std::fs::write(p.boot.join("vmlinuz-6.18.65-gentoo-dist-bin"), "old").unwrap();
        let f = Fake {
            calls: Mutex::new(vec![]),
            lsinitrd: "usr/bin/dracut\n".into(),
        };
        let r = "6.18.71-p1-gentoo-dist-bin";
        // ZFS boot environments: the new kernel is a one-shot trial, nothing to take out of the menu
        std::fs::create_dir_all(p.root.join("etc/horcrux")).unwrap();
        std::fs::write(p.root.join("etc/horcrux/be.conf"), "").unwrap();
        assert!(repair(&p, &f, &Out::default, &|_| {}).is_problem());
        assert!(p.boot.join(format!("vmlinuz-{r}")).exists());
        std::fs::remove_file(p.root.join("etc/horcrux/be.conf")).unwrap();
        // it is the running kernel
        std::fs::write(p.proc.join("sys/kernel/osrelease"), format!("{r}\n")).unwrap();
        std::fs::remove_file(p.boot.join(format!("initramfs-{r}.img"))).unwrap();
        assert!(repair(&p, &f, &Out::default, &|_| {}).is_problem());
        assert!(p.boot.join(format!("vmlinuz-{r}")).exists());
    }

    #[test]
    fn repair_runs_the_plan_then_emerge_config_and_reports_failure_honestly() {
        let d = tempfile::tempdir().unwrap();
        let p = setup(d.path(), "zfs");
        let f = Fake {
            calls: Mutex::new(vec![]),
            lsinitrd: String::new(),
        };
        let k = repair(&p, &f, &|| Out::default(), &|_| {});
        assert!(k.is_problem(), "{k:?}");
        let calls = f.calls.lock().unwrap().join("\n");
        assert!(
            calls.contains("emerge --config =sys-kernel/gentoo-kernel-bin-6.18.71_p1:6.18.71_p1"),
            "{calls}"
        );
    }

    #[test]
    fn skipped_updates_are_read_from_the_portage_warning() {
        let t = "\n!!! Multiple package instances\n\nWARNING: One or more updates/rebuilds have been skipped due to a dependency conflict:\n\nsys-kernel/gentoo-kernel-bin:6.18.71_p1::gentoo\n  (sys-kernel/gentoo-kernel-bin-6.18.71_p1:6.18.71_p1/6.18.71_p1::gentoo, ebuild scheduled for merge) conflicts with\n    <=sys-fs/zfs-kmod-2.3.9\n\nsys-fs/zfs:0\n  (...)\n\nNOTE: some other text\n";
        assert_eq!(
            skipped_updates(t),
            vec!["sys-kernel/gentoo-kernel-bin", "sys-fs/zfs"]
        );
        assert!(skipped_report(&skipped_updates(t))
            .unwrap()
            .contains("KERNEL update"));
        assert!(skipped_updates("Total: 3 packages\n").is_empty());
        assert!(skipped_report(&[]).is_none());
    }
}
