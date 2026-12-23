//! Lane E (Devices & Traffic) owns this file.
use super::{item, Section};
pub const SECTION: Section = Section {
    key: "traffic",
    label: "Traffic",
    icon: "chart",
    href: "/monitoring",
    any_feature: &[],
    router_only: false,
    items: &[
        item(
            "monitoring",
            "Live traffic",
            "/monitoring",
            &[],
            "monitoring bandwidth rates connections",
            false,
        ),
        item(
            "insights",
            "Insights",
            "/insights",
            &[],
            "insights countries asn top talkers history",
            true,
        ),
    ],
};
