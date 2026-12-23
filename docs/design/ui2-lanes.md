# UI v2 lanes B to F: who owns what (Patronus)

Written by the foundation run (lane A, 2026-12-22). A copy lives in the repo as `docs/design/ui2-lanes.md`. Read `crates/patronus-web/src/ui2/mod.rs` first.

## 1. What lane A built (and you must not edit)

| File | What it is |
|---|---|
| `crates/patronus-web/ui-kit/kit.js`, `kit.css`, `kit.pin` | The shared kit, vendored from Horcrux `ui-kit/`. **Never edit here.** Change it upstream in Horcrux, then copy and re-pin (`ci/check-ui-kit-pin.py` fails on drift). |
| `src/ui2/mod.rs` | `Kind`, `try_render`, `wants`, `routes`, `is_public_path`. |
| `src/ui2/switch.rs` | The switch: `?ui=2\|1` > the user's setting > cookie `patronus_ui` > unit default (`PATRONUS_WEB_UI`, `[web] ui = "v2"`). |
| `src/ui2/shell.rs` | The frame: `Ctx::new`, `Page`, `page()`, `bare()`. |
| `src/ui2/core.rs` | Login, first run, setup wizard, Overview, 404, `/api/v1/ui/*`. |
| `src/ui2/assets.rs` | Serves `/ui2/a/<name>` from compiled-in files (ETag, must-revalidate). |
| `src/ui2/lanes/mod.rs` | Merges the five lane files. **Never changes again.** |
| `src/ui2/menu/mod.rs` | The menu data types. |
| `ui2/js/{shell,login,firstrun,wizard,overview,review}.js` | Lane A page scripts. |
| `src/routes/mod.rs` router wiring | Already calls `ui2::routes()` and the 404 fallback. |

## 2. Per-lane ownership

Each lane owns exactly these files, and nothing else. Two lanes never edit the same file.

| Lane | Rail section | Old routes it moves (keep the route, add a v2 branch) | Menu file | Rust file | Script prefix | e2e |
|---|---|---|---|---|---|---|
| B Firewall | Firewall | `/firewall`, `/api/firewall/*` stays as is, `/states` view | `src/ui2/menu/firewall.rs` | `src/ui2/lanes/b_firewall.rs` | `ui2/js/fw-*.js` | `ci/ui2-fw-e2e.py` |
| C Network | Network | `/interfaces`, `/network`, `/dhcp`, `/dns`, `/ntp`, `/routing`, `/wifi`, `/qos`, `/svc/*` except `ids` and `l2tp` (reverse proxy, guest, services) | `src/ui2/menu/network.rs` | `src/ui2/lanes/c_network.rs` | `ui2/js/net-*.js` | `ci/ui2-net-e2e.py` |
| D VPN | VPN | `/vpn`, `/svc/l2tp`, IPsec road warrior | `src/ui2/menu/vpn.rs` | `src/ui2/lanes/d_vpn.rs` | `ui2/js/vpn-*.js` | `ci/ui2-vpn-e2e.py` |
| E Devices & Traffic | Devices, Traffic | `/segmentation` (+ `/time`, `/dns`), `/device`, `/insights`, `/monitoring` | `src/ui2/menu/devices.rs`, `traffic.rs` | `src/ui2/lanes/e_devices_traffic.rs` | `ui2/js/dev-*.js`, `ui2/js/trf-*.js` | `ci/ui2-dev-e2e.py` |
| F System | System | `/system`, `/diagnostics`, `/logs`, `/activity`, `/ha`, `/packages`, `/svc/ids`, licences | `src/ui2/menu/system.rs` | `src/ui2/lanes/f_system.rs` | `ui2/js/sys-*.js` | `ci/ui2-sys-e2e.py` |

Notes:
* `/review` and the bottom bar are lane A's; lanes only call `PK.stage` (section 5).
* The menu items for your pages already exist as placeholders in your menu file. Rename, add or remove items **only in that file**. An item that has no v2 page yet still links to the old page, so nothing is a dead end while lanes land in different weeks.
* New JSON endpoints you need go in your own Rust file under `/api/v1/ui/<lane>/...`. Existing `/api/*` routes are unchanged: the UI is a client of the same API.

## 3. Forbidden for every lane

`src/ui2/{mod,shell,core,assets,switch}.rs`, `src/ui2/lanes/mod.rs`, `src/ui2/menu/mod.rs`, any other lane's files, `ui-kit/*` (change upstream, re-pin), `ui2/js/{shell,login,firstrun,wizard,overview,review}.js`, `crates/patronus-web/src/routes/mod.rs` router wiring, `Cargo.toml` feature lists, the ebuilds, and `ci/check-ui-kit-pin.py`. If you need something from those, write the request in your PR notes for lane A, or ask in `~/.ctg/state/ui-kit-log.md` for kit changes.

The one shared file you do touch is the old handler of a page you move (for example the `/firewall` handler in `routes/`). Touch only the first lines (section 4). Two lanes never move the same handler.

## 4. How a page moves (the handler pattern)

Keep the route. In the old handler add, at the top:

```rust
#[cfg(feature = "ui-v2")]
if crate::ui2::wants(&state, &headers, &uri, Some(&session)).await {
    let ctx = crate::ui2::shell::Ctx::new(&state, &session).await;
    let mut p = crate::ui2::shell::Page::new("Rules", "/firewall", body_html);
    p.scripts = vec!["fw-rules.js"];
    return crate::ui2::shell::page(&ctx, p);
}
```

* `wants()` is false when the feature is not built, when the switch is off, or when the user chose the old UI, so the old page is served byte for byte as before.
* Pages are never half old and half new: the whole page is v2 or the whole page is old.
* `Page.path` picks the active rail item and tab. Make it match an item in your menu file.
* Page scripts: put the file in `crates/patronus-web/ui2/js/`, list it in `ASSETS` in your `lanes/<x>.rs` as `Asset { name, content_type: "application/javascript; charset=utf-8", body: include_str!("../../../ui2/js/<file>") }`. It is then served at `/ui2/a/<name>` (public, like the kit, so the sign-in page can load it).
* `Ctx::new(&state, &session)` gives the user, `can_modify`, the access-point flag and the built features.
* Escape everything you interpolate: `shell::esc`; put data for the script in `shell::json_in_script` (a `<script type=application/json>` block, safe against `</script>`).
* Everything in your Rust that touches `ui2::shell` is `#[cfg(feature = "ui-v2")]`; the embedded tiers build without it.

## 5. Kit rules (the page scripts)

* One global `PK` (see `ui-kit/README.md` and `components.html`, which shows every component in every state).
* **Saves go through `PK.stage(url, {method, body, label, group})`.** When the staged-apply API is on this build it sends `X-Stage: 1` and the change is held in the bottom bar and the Review page; when it is not, it saves at once and says so. Never call `fetch` for a save yourself.
* **Every action is registered in the palette**: `PK.palette.register({id, label, hint, keywords, run})`; every list has a `PK.palette.provider`.
* Tables: `PK.table`. Charts: `PK.chart`. States: `PK.empty`, `PK.errorState`, `PK.banner`, `PK.pill`. Confirmations: `PK.confirm`. No hand-made modals.
* Put `data-testid` on every control your e2e touches.
* Live data: `PK.live.start({url, every, onData, onLost, onBack})` (two misses = offline banner; 401 goes to `/login?next=`).
* Button words: **Add**. Shortcuts: `PK.shortcuts.go('x', 'label', '/path')` is listed in the `?` sheet.

## 6. Honest data (a gate, not a wish)

* Show only what an API can say. If the API cannot say it, **do not draw it**. The mockup's numbers (devices online, blocked today, per-network history, top devices) are sample text; none of them may ship. If the data is missing say so in a sentence (`PK.empty`).
* A chart draws only measured samples. If it only has samples since the page opened, its title says "since you opened this page".
* `routes/honesty_tests.rs` and `dashboard_tests.rs` must stay green. Add your own honesty test beside your Rust file: it fetches the page and asserts none of the mockup sample strings are in it.
* Before landing, check at least 12 figures on your pages against the API and note them in your result.

## 7. Tests every lane must add and pass

1. Rust: a unit test that the old handler serves the old page when the switch is off (no `ui2` markers: `id="rail"`, `/ui2/a/`), and one that the v2 page has your `data-testid`s.
2. Browser e2e in your own `ci/ui2-<x>-e2e.py` (copy the structure of `ci/ui2-e2e.py`; run with `ci/ui2-e2e.sh` pattern) on a real install: click every page of your section from the rail (never by address), every state of every control you add, both themes, widths 390 / 1366 / 1440 / 1920, keyboard only (Tab order, Enter, Esc, `?`, Ctrl K), chromium and firefox, no console errors.
3. Screenshots side by side with `mockup.html` at 1440 dark and light, and a phone shot. Fix the differences.
4. The usability bar `~/.ctg/state/usability-bar.md` and the kit decisions `~/.ctg/state/ui-kit-decisions.md`.
5. `cargo fmt`, `cargo clippy -p patronus-web --all-targets -- -D warnings`, `cargo test -p patronus-web --lib`, and `ci/check-ui-kit-pin.py`.

## 8. Order, landing and the interim state

* Build and test on rw-man-04, 05 or 07 (arm64, capped containers), never rw-man-02 or 06 unless KVM is needed.
* Land small steps through `ff-merge-when-green.sh patronus <branch>`; rebase often. Each lane touches different files, so trains do not collide.
* **Interim:** until a lane lands, its menu items open the old pages (they are plain links). With the switch off, nothing changes anywhere.
* Embedded tiers keep the old UI: their feature lists do not contain `ui-v2`. Do not add it. The cost of the feature on the standard tier is in `result.md` (about +260 KB stripped, +64 KB compressed on a 29.6 MB binary).

## 9. What lane A did not do (so nobody assumes it exists)

* The setup wizard has **3 steps** (WAN, LAN, review): the real `/api/setup/apply` has no administrator or time-zone step, the account is created at first run. It does not claim an automatic 2-minute undo.
* No "Customize" dashboard widget layout yet.
* No "Add" button in the top bar yet. Register your add actions with `PK.palette.register` (they appear in Ctrl K); a top-bar Add menu needs a small shell change, so ask lane A rather than editing `shell.rs`.
* The bottom bar and Review page are built and hidden until `GET /api/staged/count` answers on this build.
* Overview has no per-network history, devices-online or blocked-today numbers, because no API provides them.
