//! Lane D (VPN) owns this file.
use super::{item, Section};
pub const SECTION: Section = Section {
    key: "vpn",
    label: "VPN",
    icon: "lock",
    href: "/vpn",
    any_feature: &["wireguard", "ipsec", "openvpn", "l2tp"],
    router_only: true,
    items: &[
        item(
            "vpn",
            "VPN",
            "/vpn",
            &["wireguard", "ipsec", "openvpn", "l2tp"],
            "wireguard ipsec openvpn tunnel phone laptop site to site road warrior",
            true,
        ),
        item("l2tp", "L2TP server", "/svc/l2tp", &["l2tp"], "l2tp", true),
    ],
};
