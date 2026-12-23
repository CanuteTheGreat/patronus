//! The menu, built on the server from the feature keys of this build (no flash of the full menu).
//! One file per rail section: the lane that owns a section edits only its file. An item names the route it
//! opens. While a page has no v2 version the route is the old page; when its lane lands the v2 page it
//! keeps the same route (the handler decides by `ui2::try_render` / `switch::wants_v2`), so links never move.

mod devices;
mod firewall;
mod network;
mod overview;
mod system;
mod traffic;
mod vpn;

/// One menu entry. `any_feature`: shown when this build has at least one of these Cargo features (empty = always).
pub struct Item {
    pub key: &'static str,
    pub label: &'static str,
    pub href: &'static str,
    pub any_feature: &'static [&'static str],
    /// extra words that find it in the search palette
    pub words: &'static str,
    /// the main router does this job; hidden on an access point
    pub router_only: bool,
}

pub struct Section {
    pub key: &'static str,
    pub label: &'static str,
    pub icon: &'static str,
    pub href: &'static str,
    pub any_feature: &'static [&'static str],
    pub router_only: bool,
    pub items: &'static [Item],
}

pub const fn item(
    key: &'static str,
    label: &'static str,
    href: &'static str,
    any_feature: &'static [&'static str],
    words: &'static str,
    router_only: bool,
) -> Item {
    Item {
        key,
        label,
        href,
        any_feature,
        words,
        router_only,
    }
}

/// Rail order. Overview first, System last.
pub const ALL: &[&Section] = &[
    &overview::SECTION,
    &firewall::SECTION,
    &network::SECTION,
    &vpn::SECTION,
    &devices::SECTION,
    &traffic::SECTION,
    &system::SECTION,
];

fn has(built: &[&str], any: &[&str]) -> bool {
    any.is_empty() || any.iter().any(|f| built.contains(f))
}

pub struct VisibleSection {
    pub section: &'static Section,
    pub items: Vec<&'static Item>,
}

/// The sections and items this unit shows. `ap`: an access point (router jobs hidden).
pub fn visible(built: &[&str], ap: bool) -> Vec<VisibleSection> {
    ALL.iter()
        .filter(|s| has(built, s.any_feature) && !(ap && s.router_only))
        .map(|s| VisibleSection {
            section: s,
            items: s
                .items
                .iter()
                .filter(|i| has(built, i.any_feature) && !(ap && i.router_only))
                .collect(),
        })
        .collect()
}

/// Which section and item a path belongs to (longest matching href wins). Unknown path = no active entry.
pub fn locate(vis: &[VisibleSection], path: &str) -> Option<(&'static str, &'static str)> {
    let mut best: Option<(usize, &'static str, &'static str)> = None;
    for v in vis {
        let mut cands: Vec<(&'static str, &'static str)> =
            v.items.iter().map(|i| (i.href, i.key)).collect();
        cands.push((v.section.href, v.section.key));
        for (href, key) in cands {
            let hit = if href == "/" {
                path == "/"
            } else {
                path == href || path.starts_with(&format!("{href}/"))
            };
            if hit && best.is_none_or(|(l, _, _)| href.len() > l) {
                best = Some((href.len(), v.section.key, key));
            }
        }
    }
    best.map(|(_, s, i)| (s, i))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_href_is_an_absolute_path_and_keys_are_unique() {
        let mut seen = std::collections::HashSet::new();
        for s in ALL {
            assert!(s.href.starts_with('/'));
            assert!(seen.insert(format!("s:{}", s.key)), "dup section {}", s.key);
            for i in s.items {
                assert!(i.href.starts_with('/'), "{}", i.href);
                assert!(
                    seen.insert(format!("{}:{}", s.key, i.key)),
                    "dup item {}",
                    i.key
                );
            }
        }
    }

    #[test]
    fn features_hide_items_and_ap_hides_router_jobs() {
        let none: Vec<&str> = vec![];
        let v = visible(&none, false);
        let net = v.iter().find(|s| s.section.key == "network").unwrap();
        assert!(
            !net.items.iter().any(|i| i.key == "dhcp"),
            "dhcp needs its feature"
        );
        let full = visible(&["dhcp", "dns", "wireguard"], false);
        assert!(full
            .iter()
            .find(|s| s.section.key == "network")
            .unwrap()
            .items
            .iter()
            .any(|i| i.key == "dhcp"));
        assert!(full.iter().any(|s| s.section.key == "vpn"));
        let ap = visible(&["dhcp", "wireguard"], true);
        assert!(!ap.iter().any(|s| s.section.key == "firewall"));
    }

    #[test]
    fn locate_picks_the_longest_match() {
        let v = visible(&["segmentation", "dhcp"], false);
        assert_eq!(locate(&v, "/"), Some(("overview", "overview")));
        assert_eq!(locate(&v, "/segmentation/time"), Some(("devices", "time")));
        assert_eq!(locate(&v, "/dhcp"), Some(("network", "dhcp")));
        assert_eq!(locate(&v, "/nowhere"), None);
    }
}
