//! Lane E (Devices & Traffic) owns this file.
use super::{item, Section};
pub const SECTION: Section = Section {
    key: "traffic",
    label: "Traffic",
    icon: "chart",
    href: "/traffic",
    any_feature: &[],
    router_only: false,
    items: &[
        item(
            "traffic",
            "Who uses the bandwidth",
            "/traffic",
            &[],
            "traffic bandwidth history usage per device countries asn top talkers insights",
            false,
        ),
        item(
            "live",
            "Live now",
            "/traffic/live",
            &[],
            "monitoring live rates connections conntrack throughput",
            false,
        ),
        item(
            "internet",
            "Internet quality",
            "/traffic/internet",
            &[],
            "uplink gateway latency loss outages sla probes wan health",
            false,
        ),
        item(
            "tsettings",
            "Settings",
            "/traffic/settings",
            &[],
            "traffic history retention accounting exclusions privacy delete database countries",
            false,
        ),
    ],
};
