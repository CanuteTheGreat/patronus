//! The page frame of the new UI: top bar, rail, side list, bottom bar, phone tab bar.
//!
//! Lanes draw a page with [`page`]: they give the title, the path (which selects the menu entry), the body
//! HTML and the names of their page scripts; everything around it (and the section tabs, the offline banner,
//! the palette entries, the live dot, the pending-changes bar) comes from here. The markup uses the kit's
//! class names only; the same shapes are drawn by Horcrux.

use super::menu;
use crate::auth::Session;
use crate::state::AppState;
use axum::response::{Html, IntoResponse, Response};

/// Escape text for HTML (text and attribute values).
pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            _ => o.push(c),
        }
    }
    o
}

/// Make a JSON text safe inside a `<script type="application/json">` element.
pub fn json_in_script(v: &serde_json::Value) -> String {
    v.to_string()
        .replace("</", "<\\/")
        .replace("<!--", "<\\!--")
}

/// What the frame needs to know about this request.
pub struct Ctx {
    pub built: Vec<&'static str>,
    pub ap: bool,
    pub user: String,
    pub can_modify: bool,
    pub hostname: String,
    pub tier: String,
}

impl Ctx {
    pub async fn new(state: &AppState, session: &Session) -> Ctx {
        let hostname = state
            .system
            .get_info()
            .await
            .map(|i| i.hostname)
            .unwrap_or_default();
        Ctx {
            built: crate::routes::built_features(),
            ap: crate::routes::api::wifi::role() == crate::routes::api::setup::DeviceRole::Ap,
            user: session.username.clone(),
            can_modify: session.role.can_modify(),
            hostname: if hostname.is_empty() {
                "patronus".into()
            } else {
                hostname
            },
            tier: crate::routes::release_info().1,
        }
    }
}

/// One page for [`page`].
pub struct Page {
    pub title: String,
    /// The path this page lives at: selects the active rail and tab entry.
    pub path: String,
    /// The page body (inside `.page`). Escape what you interpolate (`esc`).
    pub body: String,
    /// Names of page scripts (assets served at /ui2/a/<name>), loaded after the kit and the shell.
    pub scripts: Vec<&'static str>,
    /// Fit one screen without scrolling (Overview): tighter padding.
    pub fit: bool,
    /// Hide the side list (wizards, full-width pages).
    pub notree: bool,
}

impl Page {
    pub fn new(title: &str, path: &str, body: String) -> Page {
        Page {
            title: title.into(),
            path: path.into(),
            body,
            scripts: vec![],
            fit: false,
            notree: false,
        }
    }
}

const THEME_INIT: &str = "(function(){try{var t=new URLSearchParams(location.search).get('theme')||localStorage.getItem('pk-theme');if(!t)t=matchMedia('(prefers-color-scheme: light)').matches?'light':'dark';document.documentElement.dataset.theme=t}catch(e){}})()";

fn icon(name: &str) -> String {
    // the same 24x24 line icons as kit.js (PK.ic); the server only needs the few the frame draws
    let p = match name {
        "home" => r#"<path d="M3 11l9-8 9 8v9a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z"/>"#,
        "shield" => r#"<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/>"#,
        "net" => {
            r#"<circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="19" r="2.5"/><circle cx="19" cy="19" r="2.5"/><path d="M12 7.5v4M12 11.5H5.5v5M12 11.5h6.5v5"/>"#
        }
        "lock" => {
            r#"<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>"#
        }
        "laptop" => r#"<rect x="4" y="5" width="16" height="11" rx="1.5"/><path d="M2 20h20"/>"#,
        "chart" => r#"<path d="M4 20V10M10 20V4M16 20v-8M22 20H2"/>"#,
        "gear" => {
            r#"<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M19 5l-2 2M7 17l-2 2"/>"#
        }
        "search" => r#"<circle cx="11" cy="11" r="6.5"/><path d="M20 20l-4.2-4.2"/>"#,
        "more" => {
            r#"<circle cx="5" cy="12" r="1.2"/><circle cx="12" cy="12" r="1.2"/><circle cx="19" cy="12" r="1.2"/>"#
        }
        "tree" => r#"<path d="M3 6h18M3 12h18M3 18h18"/>"#,
        "sun" => {
            r#"<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M2 12h2M20 12h2M5 5l1.5 1.5M17.5 17.5L19 19M19 5l-1.5 1.5M6.5 17.5L5 19"/>"#
        }
        "help" => {
            r#"<circle cx="12" cy="12" r="9"/><path d="M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.7.4-1 .9-1 1.7M12 17h.01"/>"#
        }
        "user" => r#"<circle cx="12" cy="8" r="4"/><path d="M4 21c0-4 4-6 8-6s8 2 8 6"/>"#,
        _ => r#"<circle cx="12" cy="12" r="9"/>"#,
    };
    format!(r#"<svg class="i" viewBox="0 0 24 24" aria-hidden="true">{p}</svg>"#)
}

fn big(name: &str) -> String {
    icon(name).replacen("class=\"i\"", "class=\"i lg\"", 1)
}
fn small(name: &str) -> String {
    icon(name).replacen("class=\"i\"", "class=\"i sm\"", 1)
}

/// The full frame around `p.body`.
pub fn page(ctx: &Ctx, p: Page) -> Response {
    let vis = menu::visible(&ctx.built, ctx.ap);
    let loc = menu::locate(&vis, &p.path);
    let (act_sec, act_item) = loc.unwrap_or(("", ""));

    let rail: String = vis
        .iter()
        .map(|v| {
            let s = v.section;
            let act = s.key == act_sec;
            format!(
                r#"<a href="{h}" class="{c}" title="{l}"{cur} data-testid="rail-{k}">{i}<span>{l}</span>{badge}</a>"#,
                h = esc(s.href),
                c = if act { "act" } else { "" },
                l = esc(s.label),
                cur = if act { r#" aria-current="page""# } else { "" },
                k = s.key,
                i = big(s.icon),
                badge = if s.key == "overview" { r#"<span class="badge" data-attn style="display:none"></span>"# } else { "" },
            )
        })
        .collect::<String>();

    // everything by name, from the More menu (rail) and the phone
    let mut more: Vec<serde_json::Value> = Vec::new();
    for v in &vis {
        for i in &v.items {
            more.push(serde_json::json!({"t": i.label, "i": v.section.icon, "h": i.href}));
        }
    }
    let more_json = esc(&serde_json::Value::Array(more.clone()).to_string());
    let rail = format!(
        r#"{rail}<span class="sp"></span><button class="ri" data-pk="menu" data-items="{more_json}" title="Everything else, by name" data-testid="rail-more">{}<span>More</span></button>"#,
        big("more")
    );

    // phone tab bar: the first four sections + More
    let tabbar: String = vis
        .iter()
        .take(4)
        .map(|v| {
            format!(
                r#"<a href="{}" class="{}">{}{}</a>"#,
                esc(v.section.href),
                if v.section.key == act_sec { "act" } else { "" },
                big(v.section.icon),
                esc(v.section.label)
            )
        })
        .collect::<String>()
        + &format!(
            r#"<button data-pk="menu" data-items="{more_json}">{}More</button>"#,
            big("more")
        );

    // section tabs when the section has more than one entry
    let tabs = vis
        .iter()
        .find(|v| v.section.key == act_sec && v.items.len() > 1)
        .map(|v| {
            let t: String = v
                .items
                .iter()
                .map(|i| {
                    let a = i.key == act_item;
                    format!(
                        r#"<a href="{}" role="tab" class="{}" aria-selected="{}">{}</a>"#,
                        esc(i.href),
                        if a { "act" } else { "" },
                        a,
                        esc(i.label)
                    )
                })
                .collect();
            format!(
                r#"<nav class="tabs" role="tablist" aria-label="{} pages">{t}</nav>"#,
                esc(v.section.label)
            )
        })
        .unwrap_or_default();

    let boot = serde_json::json!({
        "menu": vis.iter().map(|v| serde_json::json!({
            "key": v.section.key, "label": v.section.label, "href": v.section.href, "icon": v.section.icon,
            "items": v.items.iter().map(|i| serde_json::json!({"key": i.key, "label": i.label, "href": i.href, "words": i.words})).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "user": ctx.user, "canModify": ctx.can_modify, "host": ctx.hostname, "ap": ctx.ap, "tier": ctx.tier,
        "version": env!("CARGO_PKG_VERSION"), "build": patronus_core::buildinfo::current().json(), "path": p.path,
    });

    let user_items = serde_json::json!([
        {"t": format!("Signed in as {}", ctx.user), "i": "user", "h": "/system"},
        "-",
        {"t": "Use the previous interface", "i": "undo", "post": "/api/v1/ui/preference?ui=1", "then": "/"},
        {"t": "Sign out", "i": "x", "post": "/api/auth/logout", "then": "/login"},
    ]);

    let scripts: String = p
        .scripts
        .iter()
        .map(|s| format!(r#"<script src="/ui2/a/{s}" defer></script>"#))
        .collect();

    let html = format!(
        r##"<!doctype html>
<html lang="en" data-theme="dark"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} · Patronus</title>
<link rel="icon" href="/favicon.ico" sizes="any"><link rel="icon" href="/favicon-32.png" type="image/png" sizes="32x32"><link rel="apple-touch-icon" href="/apple-touch-icon.png">
<link rel="stylesheet" href="/ui2/a/kit.css">
<script>{THEME_INIT}</script></head>
<body class="kit"><a class="skip" href="#main">Skip to content</a>
<div id="app" class="{notree}">
<header id="top">
<button class="btn ghost icon phonly" data-pk="toggletree" aria-label="Open the list of networks" data-testid="treebtn">{i_tree}</button>
<a class="brand" href="/"><img alt="" src="/brand/mark.png" width="30" height="30"><span>Patronus</span></a>
<span class="hostpill hidephone" data-testid="hostpill">{i_shield}{host}</span>
<button class="search" data-pk="palette" aria-label="Search or run a command" data-testid="search">{i_search}<span>Search pages, settings and actions…</span><kbd class="hidephone">Ctrl K</kbd></button>
<span class="livedot" data-testid="livedot"><i></i><span>Live</span></span>
<button class="btn ghost icon hidephone" data-pk="theme" aria-label="Switch dark and light" title="Dark / light" data-testid="theme">{i_sun}</button>
<button class="btn ghost icon hidephone" data-pk="help" aria-label="Keyboard shortcuts" title="Keyboard shortcuts ( ? )" data-testid="help">{i_help}</button>
<button class="btn ghost hidephone" data-pk="menu" data-items="{user_items}" data-testid="usermenu">{i_user}<span>{user}</span></button>
</header>
<nav id="rail" aria-label="Sections">{rail}</nav>
<aside id="tree" aria-label="Networks and ports"></aside>
<main id="main" tabindex="-1"><div id="pk-offline" role="alert"></div><div class="page{fit}">{tabs}{body}</div></main>
<footer id="dock" hidden></footer>
<nav id="tabbar" aria-label="Sections">{tabbar}</nav>
</div>
<div id="toasts" aria-live="polite"></div>
<script id="pk-boot" type="application/json">{boot}</script>
<script src="/ui2/a/kit.js"></script><script src="/ui2/a/shell.js"></script>{scripts}
</body></html>"##,
        title = esc(&p.title),
        notree = if p.notree { "notree" } else { "" },
        i_tree = icon("tree"),
        i_shield = small("shield"),
        i_search = small("search"),
        i_sun = icon("sun"),
        i_help = icon("help"),
        i_user = icon("user"),
        host = esc(&ctx.hostname),
        user = esc(&ctx.user),
        user_items = esc(&user_items.to_string()),
        fit = if p.fit { " fit" } else { "" },
        boot = json_in_script(&boot),
        body = p.body,
    );
    Html(html).into_response()
}

/// A page without the frame (sign-in, first run, wizard): a centred card on the kit's background.
pub fn bare(title: &str, body: String, scripts: &[&str], boot: serde_json::Value) -> Response {
    let scripts: String = scripts
        .iter()
        .map(|s| format!(r#"<script src="/ui2/a/{s}" defer></script>"#))
        .collect();
    let html = format!(
        r##"<!doctype html>
<html lang="en" data-theme="dark"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} · Patronus</title>
<link rel="icon" href="/favicon.ico" sizes="any"><link rel="icon" href="/favicon-32.png" type="image/png" sizes="32x32"><link rel="apple-touch-icon" href="/apple-touch-icon.png">
<link rel="stylesheet" href="/ui2/a/kit.css">
<script>{THEME_INIT}</script></head>
<body class="kit"><a class="skip" href="#main">Skip to content</a>
<main id="main" class="auth" tabindex="-1">{body}</main>
<div id="toasts" aria-live="polite"></div>
<script id="pk-boot" type="application/json">{boot}</script>
<script src="/ui2/a/kit.js"></script>{scripts}
</body></html>"##,
        title = esc(title),
        boot = json_in_script(&boot),
    );
    Html(html).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> Ctx {
        Ctx {
            built: vec!["dhcp", "wireguard"],
            ap: false,
            user: "ron".into(),
            can_modify: true,
            hostname: "gw<1>".into(),
            tier: "standard".into(),
        }
    }

    async fn body(r: Response) -> String {
        let b = axum::body::to_bytes(r.into_body(), 1 << 22).await.unwrap();
        String::from_utf8(b.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn frame_has_the_landmarks_and_escapes() {
        let mut p = Page::new("A <b>", "/dhcp", "<p id=x>hi</p>".into());
        p.scripts = vec!["overview.js"];
        let h = body(page(&ctx(), p)).await;
        for need in [
            "id=\"rail\"",
            "id=\"tree\"",
            "id=\"main\"",
            "id=\"dock\"",
            "id=\"tabbar\"",
            "id=\"top\"",
            "href=\"#main\"",
            "/ui2/a/overview.js",
            "data-testid=\"search\"",
        ] {
            assert!(h.contains(need), "missing {need}");
        }
        assert!(h.contains("gw&lt;1&gt;"), "host name escaped in the markup");
        assert!(!h.contains(">gw<1><"), "host name never raw in the markup");
        assert!(h.contains("A &lt;b&gt; · Patronus"));
        // active entry: DHCP lives in Network, which gets its tabs
        assert!(h.contains(r#"aria-selected="true">DHCP"#), "{h}");
    }

    #[tokio::test]
    async fn menu_hides_what_the_build_lacks() {
        let h = body(page(&ctx(), Page::new("x", "/", String::new()))).await;
        assert!(h.contains("data-testid=\"rail-vpn\""), "wireguard built");
        // the device list works without segmentation; only its group pages need it
        assert!(h.contains("data-testid=\"rail-devices\""), "device list");
        assert!(!h.contains("/devices/groups"), "no segmentation");
        assert!(!h.contains("/qos"), "qos not built");
    }

    #[test]
    fn json_in_script_cannot_close_the_element() {
        let v = serde_json::json!({"a": "</script><script>x"});
        assert!(!json_in_script(&v).contains("</script"));
    }
}
