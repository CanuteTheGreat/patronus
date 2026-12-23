//! Lane E (Devices & Traffic) owns this file.
use super::{item, Section};
pub const SECTION: Section = Section {
    key: "devices",
    label: "Devices",
    icon: "laptop",
    href: "/devices",
    any_feature: &[],
    router_only: true,
    items: &[
        item(
            "devices",
            "All devices",
            "/devices",
            &[],
            "devices clients hosts names rename who is on my network leases wifi stations",
            true,
        ),
        item(
            "groups",
            "Groups & isolation",
            "/devices/groups",
            &["segmentation"],
            "segmentation groups isolate iot kids guests links services",
            true,
        ),
        item(
            "time",
            "Time limits",
            "/devices/time",
            &["segmentation"],
            "schedule pause internet kids bedtime parental",
            true,
        ),
        item(
            "dnspolicy",
            "DNS policy",
            "/devices/dns",
            &["segmentation"],
            "dns policy filter per group per device block sites",
            true,
        ),
    ],
};
