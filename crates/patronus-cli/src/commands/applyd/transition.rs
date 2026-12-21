//! Reconcile network policy before starting client services. Keep VRRP running.
pub(super) fn order(master: bool, held: &[&'static str]) -> Vec<&'static str> {
    let mut steps = vec!["interfaces"];
    if !master {
        steps.push("sysctl");
    }
    steps.extend(["routes", "firewall"]);
    steps.extend(held.iter().copied().filter(|name| *name != "ha"));
    if master {
        steps.push("sysctl");
    }
    steps
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demotion_requests_wan_shutdown_first() {
        assert_eq!(
            order(false, &["dhcp", "ha", "dns", "wireguard"]),
            [
                "interfaces",
                "sysctl",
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
                "sysctl"
            ]
        );
    }
}
