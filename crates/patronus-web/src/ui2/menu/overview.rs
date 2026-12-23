use super::{item, Section};
pub const SECTION: Section = Section {
    key: "overview",
    label: "Overview",
    icon: "home",
    href: "/",
    any_feature: &[],
    router_only: false,
    items: &[item(
        "overview",
        "Overview",
        "/",
        &[],
        "home status dashboard",
        false,
    )],
};
