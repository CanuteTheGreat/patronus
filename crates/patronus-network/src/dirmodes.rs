//! Modes of the directories every login depends on: `/`, `/etc`, `/etc/ssh`, `/usr`, `/root`.
//!
//! sshd refuses a certificate login when a directory on the way to its files is writable by group or others ("bad ownership
//! or modes for directory /etc"), and a group-writable /etc is wrong on a firewall anyway. Found 2026-12-29 on both house
//! routers (/etc 0775, /usr 0775). Cause: the image build copies overlay directories out of a git checkout (git keeps no
//! directory modes, a CI checkout under umask 002 gives 0775) and a Docker `COPY dir/ /` sets the mode of the directories it
//! copies onto the existing ones. The image build now normalises them (gentoo/live-iso/project/setup.sh); this module repairs
//! the machines that were installed from such an image, in both update paths.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

/// (path below the root, mode bits that must NOT be set)
const WATCHED: [(&str, u32); 5] = [
    ("/", 0o022),
    ("/etc", 0o022),
    ("/etc/ssh", 0o022),
    ("/usr", 0o022),
    ("/root", 0o077),
];

/// One finding: the directory and its mode now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wrong {
    pub path: String,
    pub mode: u32,
    /// the mode it gets (or got) when repaired
    pub fixed: u32,
}

impl std::fmt::Display for Wrong {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} is {:04o} (should be {:04o})",
            self.path, self.mode, self.fixed
        )
    }
}

/// Directories of `root` owned by `owner_uid` (0 on a router) whose mode is wrong. Missing directories are fine.
pub fn check(root: &Path, owner_uid: u32) -> Vec<Wrong> {
    let mut v = Vec::new();
    for (p, bad) in WATCHED {
        let full = root.join(p.trim_start_matches('/'));
        let Ok(m) = std::fs::symlink_metadata(&full) else {
            continue;
        };
        if !m.is_dir() || m.uid() != owner_uid {
            continue;
        }
        let mode = m.mode() & 0o7777;
        if mode & bad != 0 {
            v.push(Wrong {
                path: p.into(),
                mode,
                fixed: mode & !bad,
            });
        }
    }
    v
}

/// Repair what `check` finds; returns what was changed.
pub fn fix(root: &Path, owner_uid: u32) -> Vec<Wrong> {
    let found = check(root, owner_uid);
    let mut done = Vec::new();
    for w in found {
        let full = root.join(w.path.trim_start_matches('/'));
        if std::fs::set_permissions(&full, std::fs::Permissions::from_mode(w.fixed)).is_ok() {
            done.push(w);
        }
    }
    done
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_writable_directories_are_found_and_repaired() {
        let d = tempfile::tempdir().unwrap();
        let uid = std::fs::metadata(d.path()).unwrap().uid();
        for (p, m) in [
            ("etc", 0o775),
            ("etc/ssh", 0o755),
            ("usr", 0o775),
            ("root", 0o750),
        ] {
            std::fs::create_dir_all(d.path().join(p)).unwrap();
            std::fs::set_permissions(d.path().join(p), std::fs::Permissions::from_mode(m)).unwrap();
        }
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let w = check(d.path(), uid);
        let names: Vec<&str> = w.iter().map(|x| x.path.as_str()).collect();
        assert_eq!(names, vec!["/etc", "/usr", "/root"], "{w:?}");
        assert!(w[0].to_string().contains("0775"));
        // somebody else's directory is not ours to change
        assert!(check(d.path(), uid + 1).is_empty());
        assert_eq!(fix(d.path(), uid).len(), 3);
        let mode = |p: &str| std::fs::metadata(d.path().join(p)).unwrap().mode() & 0o7777;
        assert_eq!(
            (mode("etc"), mode("usr"), mode("root"), mode("etc/ssh")),
            (0o755, 0o755, 0o700, 0o755)
        );
        assert!(check(d.path(), uid).is_empty());
    }
}
