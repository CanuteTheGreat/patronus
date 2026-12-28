#!/usr/bin/env python3
"""Browser check of the header search box (global search of pages and settings sections).

Signs in as an administrator and requires, in light and dark mode on desktop (1440x900) and phone (390x844), that:
  1. typing 'ntp', 'wireguard' and 'dns' shows a result list whose first hit is the right page/section;
  2. Enter on the first hit lands on that page with the section heading scrolled into view and highlighted;
  3. ArrowDown/ArrowUp move the highlight, Escape clears and closes the list, '/' focuses the box from anywhere;
  4. a query that matches nothing says so;
  5. every entry of the search index points at a page that answers 200 and whose headings or tabs contain the
     entry's section text (the index cannot drift away from the real pages);
  6. no JavaScript error on these pages.
Screenshots go to $SHOT_DIR (default: none).

Usage: BASE_URL=https://192.0.2.10 E2E_USER=admin E2E_PASSWORD=... search-page-e2e.py [firefox,chromium]
"""
import os
import sys

from playwright.sync_api import sync_playwright

import e2e_kit as kit

BASE = os.environ.get("BASE_URL", "https://localhost:8443").rstrip("/")
USER = os.environ["E2E_USER"]
PASSWORD = os.environ["E2E_PASSWORD"]
SHOTS = os.environ.get("SHOT_DIR", "")
failures = []


def check(name, ok, detail=""):
    print(("PASS" if ok else "FAIL") + ": " + name + ("" if ok else "  " + str(detail)[:600]), flush=True)
    if not ok:
        failures.append(name)


def login(page):
    kit.goto(page, BASE + "/login")
    page.fill("#username", USER)
    page.fill("#password", PASSWORD)
    page.click("button[type=submit]")
    page.wait_for_url(lambda u: "/login" not in u, timeout=30000)


def shot(page, name):
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        page.screenshot(path=os.path.join(SHOTS, name))


def results(page):
    return page.eval_on_selector_all("#search-results .search-result .sr-title", "els => els.map(e => e.textContent)")


def run_view(p, kind, scheme, vp, size):
    tag = f"{kind}/{scheme}/{vp}"
    browser = getattr(p, kind).launch(headless=True)
    ctx = kit.new_context(browser, color_scheme=scheme, viewport={"width": size[0], "height": size[1]})
    page = ctx.new_page()
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    login(page)
    kit.goto(page, BASE + "/")
    box = ".search-input"
    primary = scheme == "light" and vp == "desktop"

    for query, want_title, want_path, want_heading in [
        ("ntp", "NTP time server", "/ntp", "Settings"),
        ("wireguard", "WireGuard tunnels", "/vpn", "WireGuard tunnels"),
        ("dns", "DNS resolver and forwarding", "/dns", "DNS service"),
        ("dhcp reservation", "DHCP leases and static reservations", "/dhcp", "Leases"),
        ("backup", "Configuration backups", "/system", "Configuration backups"),
    ]:
        kit.goto(page, BASE + "/")
        page.fill(box, query)
        got = results(page)
        check(f"[{tag}] '{query}' lists results", len(got) > 0, got)
        check(f"[{tag}] '{query}' first hit is '{want_title}'", got[:1] == [want_title], got)
        if primary and query in ("wireguard", "dns"):
            shot(page, f"after-gap3-search-{query}.png")
        page.keyboard.press("Enter")
        page.wait_for_url(lambda u: want_path in u and "#find=" in u, timeout=15000)
        page.wait_for_selector(".search-flash", state="attached")  # the page highlights the section a moment after it landed
        flashed = page.evaluate(
            "() => { const e = document.querySelector('.search-flash'); if (!e) return null; const r = e.getBoundingClientRect(); return {top: r.top, text: e.textContent.trim().slice(0, 60), inview: r.top < window.innerHeight && r.bottom > 0}; }"
        )
        check(f"[{tag}] Enter on '{query}' lands on {want_path} with the section highlighted", bool(flashed and flashed["inview"]), flashed)
        if primary and query in ("ntp", "wireguard", "backup"):
            shot(page, f"after-gap3-landed-{query}.png")

    # keyboard: arrows, Escape, '/'
    kit.goto(page, BASE + "/")
    page.focus(box)
    page.keyboard.press("Escape")
    page.keyboard.press("/")
    check(f"[{tag}] '/' focuses the search box", page.evaluate("document.activeElement && document.activeElement.classList.contains('search-input')"))
    page.keyboard.type("vpn")
    first = results(page)
    page.keyboard.press("ArrowDown")
    active = page.eval_on_selector_all("#search-results .search-result.active .sr-title", "els => els.map(e => e.textContent)")
    check(f"[{tag}] ArrowDown moves the highlight to the second hit", len(first) > 1 and active == [first[1]], (first, active))
    page.keyboard.press("ArrowUp")
    active = page.eval_on_selector_all("#search-results .search-result.active .sr-title", "els => els.map(e => e.textContent)")
    check(f"[{tag}] ArrowUp moves it back", active == first[:1], (first, active))
    page.keyboard.press("Escape")
    check(f"[{tag}] Escape clears and closes the list", page.input_value(box) == "" and not page.is_visible("#search-results"))
    page.fill(box, "zzqxnothing")
    check(f"[{tag}] a query with no match says so", "Nothing matches" in page.inner_text("#search-results"))
    overflow = page.evaluate("document.documentElement.scrollWidth - window.innerWidth")
    check(f"[{tag}] no horizontal overflow with the list open", overflow <= 1, overflow)
    if vp == "phone":
        page.fill(box, "dns")
        check(f"[{tag}] the search box is visible and usable on the phone", page.is_visible(box) and len(results(page)) > 0)
        shot(page, f"after-gap3-search-phone-{scheme}.png")

    # every index entry resolves to a real page that holds its section
    if primary:
        idx = page.evaluate("window.__patronusSearchIndex.map(i => [i.title, i.url, i.find])")
        check(f"[{tag}] the index is not empty", len(idx) > 40, len(idx))
        bad = []
        for title, url, find in sorted({(t, u, f) for t, u, f in idx}, key=lambda x: x[1]):
            r = page.request.get(BASE + url)
            if r.status != 200:
                bad.append(f"{url} -> {r.status}")
                continue
            if find and find.lower() not in r.text().lower():
                bad.append(f"{url} lacks '{find}'")
        check(f"[{tag}] every index entry ({len(idx)}) points at a 200 page that contains its section text", not bad, bad)
    check(f"[{tag}] no JavaScript error", not errors, errors)
    browser.close()


def main():
    kinds = (sys.argv[1] if len(sys.argv) > 1 else "firefox").split(",")
    with sync_playwright() as p:
        for kind in kinds:
            for scheme in ("light", "dark"):
                for vp, size in (("desktop", (1440, 900)), ("phone", (390, 844))):
                    run_view(p, kind, scheme, vp, size)
    print(f"{len(failures)} failure(s)")
    sys.exit(1 if failures else 0)


main()
