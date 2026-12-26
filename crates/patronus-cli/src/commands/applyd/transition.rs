//! Reconcile network policy before starting client services. Keep VRRP running.
use std::{fs::File, os::unix::fs::MetadataExt, path::Path};

/// Keep the old inode open so even a same-second MASTER/BACKUP/MASTER
/// sequence cannot reuse its identity. This is local notification state,
/// never proof that a peer released its WAN.
pub(super) struct Notification(Option<File>);

impl Notification {
    pub(super) fn pin(path: &Path) -> Self {
        Self(File::open(path).ok())
    }

    pub(super) fn current(&self, path: &Path, master: bool) -> bool {
        match (&self.0, std::fs::metadata(path)) {
            (Some(file), Ok(now)) => file
                .metadata()
                .is_ok_and(|old| old.dev() == now.dev() && old.ino() == now.ino()),
            (None, Err(e)) => !master && e.kind() == std::io::ErrorKind::NotFound,
            _ => false,
        }
    }
}

pub(super) fn order(master: bool, held: &[&'static str]) -> Vec<&'static str> {
    let mut steps = Vec::new();
    if !master {
        // forwarding off first: `interfaces` removes the WAN default route, and for the next
        // few hundred ms a forwarded packet would leave by the standby uplink and be masqueraded
        steps.push("sysctl");
    }
    steps.push("interfaces");
    steps.extend(["routes", "firewall"]);
    steps.extend(held.iter().copied().filter(|name| *name != "ha"));
    if master {
        // routes again: one that needs a held applier's interface (a WireGuard peer's network)
        // could not be installed before it was back
        steps.push("routes");
        steps.push("sysctl");
    }
    steps
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_master_notifications_are_distinct() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let next = dir.path().join("next");
        let absent = Notification::pin(&state);
        assert!(absent.current(&state, false));
        assert!(!absent.current(&state, true));
        std::fs::write(&state, "MASTER 1").unwrap();
        assert!(!absent.current(&state, false));
        let pinned = Notification::pin(&state);
        assert!(pinned.current(&state, true));
        for text in ["BACKUP 1", "MASTER 1"] {
            std::fs::write(&next, text).unwrap();
            std::fs::rename(&next, &state).unwrap();
            assert!(!pinned.current(&state, true));
        }
        assert!(Notification::pin(&state).current(&state, true));
    }

    #[test]
    fn demotion_stops_forwarding_before_the_wan_goes_away() {
        // interfaces takes the WAN default route with it; a client packet forwarded in the gap
        // between that and forwarding=0 leaves by the standby uplink, is masqueraded to this
        // member's own address and the conntrack entry is synced to the new master
        assert_eq!(
            order(false, &["dhcp", "ha", "dns", "wireguard"]),
            [
                "sysctl",
                "interfaces",
                "routes",
                "firewall",
                "dhcp",
                "dns",
                "wireguard"
            ]
        );
    }

    #[test]
    fn promotion_enables_forwarding_last() {
        assert_eq!(
            order(true, &["dhcp", "ha", "dns", "wireguard"]),
            [
                "interfaces",
                "routes",
                "firewall",
                "dhcp",
                "dns",
                "wireguard",
                "routes",
                "sysctl"
            ]
        );
    }
}
