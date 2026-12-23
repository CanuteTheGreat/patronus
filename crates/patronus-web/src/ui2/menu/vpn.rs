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
        item(
            "vpn-sites",
            "Site-to-site",
            "/vpn/sites",
            &["wireguard", "ipsec"],
            "site to site tunnel ipsec ikev2 office branch wireguard connect two networks",
            true,
        ),
        item(
            "vpn-other",
            "Other clients",
            "/vpn/other",
            &["ipsec", "openvpn", "l2tp"],
            "ipsec road warrior ikev2 openvpn l2tp windows iphone android certificate ovpn user password",
            true,
        ),
        item(
            "vpn-relay",
            "Relay",
            "/vpn/relay",
            &["wireguard"],
            "relay cgnat inbound behind carrier nat public address forwarded ports",
            true,
        ),
    ],
};
