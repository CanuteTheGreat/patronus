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
            "Phones & laptops",
            "/vpn",
            &["wireguard"],
            "wireguard phone laptop qr code add device connected last contact vpn client peer",
            true,
        ),
        item("l2tp", "L2TP server", "/svc/l2tp", &["l2tp"], "l2tp", true),
    ],
};
