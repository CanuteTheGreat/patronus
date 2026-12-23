//! Lane B (Firewall) owns this file.
use super::{item, Section};
pub const SECTION: Section = Section {
    key: "firewall",
    label: "Firewall",
    icon: "shield",
    href: "/firewall",
    any_feature: &[],
    router_only: true,
    items: &[item(
        "rules",
        "Rules & NAT",
        "/firewall",
        &[],
        "firewall rules port forward nat aliases schedules",
        true,
    )],
};
