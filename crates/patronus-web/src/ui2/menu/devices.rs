//! Lane E (Devices & Traffic) owns this file.
use super::{item, Section};
pub const SECTION: Section = Section {
    key: "devices",
    label: "Devices",
    icon: "laptop",
    href: "/segmentation",
    any_feature: &["segmentation"],
    router_only: true,
    items: &[
        item(
            "groups",
            "Groups & isolation",
            "/segmentation",
            &["segmentation"],
            "segmentation devices isolate iot kids",
            true,
        ),
        item(
            "time",
            "Time limits",
            "/segmentation/time",
            &["segmentation"],
            "schedule pause internet kids bedtime",
            true,
        ),
        item(
            "dnspolicy",
            "DNS policy",
            "/segmentation/dns",
            &["segmentation"],
            "dns policy filter per group",
            true,
        ),
    ],
};
