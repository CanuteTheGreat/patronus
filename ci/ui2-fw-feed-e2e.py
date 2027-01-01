#!/usr/bin/env python3
"""Browser e2e: a person can add, see, switch and remove a firewall threat feed by clicking (part 4, item 1a).

Both pages: the new one (Firewall > Aliases > "Add feed") and the old one (?ui=1, tab Threat Intel > "Add a custom feed").
Every field is filled with a short timeout so a field that cannot be reached fails fast and says which one.
Needs a web server with applyd beside it and a writable /proc/sys of its own network namespace (ci/ui2-fw-e2e.sh with
E2E_SCRIPT=ui2-fw-feed-e2e.py APPLYD_BIN=<patronus binary> WEB_DOCKER_ARGS='--security-opt systempaths=unconfined
--security-opt apparmor=unconfined'): the page collects a firewall change and applies it with a safety net.
Part 4 found with it: the apply from a browser failed with 401 for every collected change (HTTP/2 sends each cookie as
its own header field, the replay kept only the first).
Usage: BASE_URL=https://host:8443 E2E_USER=admin E2E_PASSWORD=... [E2E_SHOTS=dir] ui2-fw-feed-e2e.py [chromium,firefox]
"""
import os
import re
import sys
import time

from playwright.sync_api import sync_playwright

BASE = os.environ.get("BASE_URL", "https://localhost:8443").rstrip("/")
USER = os.environ["E2E_USER"]
PASSWORD = os.environ["E2E_PASSWORD"]
SHOTS = os.environ.get("E2E_SHOTS", "")
BROWSERS = (sys.argv[1] if len(sys.argv) > 1 else "chromium").split(",")
failures = []


def check(name, ok, detail=""):
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f"  [{detail}]"), flush=True)
    if not ok:
        failures.append(name)


def toast(page, *patterns, timeout=8000):
    rx = "|".join(re.escape(p) for p in patterns)
    try:
        page.wait_for_function("rx => [...document.querySelectorAll('#toasts .toast')].some(t => new RegExp(rx, 'i').test(t.textContent))", arg=rx, timeout=timeout)
        return True
    except Exception:
        return False


def step(name, fn):
    """Run one click/fill; a timeout is a named failure, not a hung run."""
    try:
        fn()
        return True
    except Exception as e:
        check(name, False, str(e).splitlines()[0])
        return False


def login(page):
    page.goto(BASE + "/?ui=2")
    page.wait_for_selector("#loginform", timeout=15000)
    page.fill("#u", USER); page.fill("#p", PASSWORD); page.click("#go")
    page.wait_for_selector("[data-testid=overview]", timeout=30000)


def feeds_via_api(page):
    return page.evaluate("async () => (await (await fetch('/api/firewall/threatintel')).json()).feeds.map(f => ({id: f.id, direction: f.direction, url: f.url, refresh_secs: f.refresh_secs, max_entries: f.max_entries, enabled: f.enabled, configured: f.configured}))")


def diag(page):
    if SHOTS:
        page.screenshot(path=os.path.join(SHOTS, "feed-diag.png"))
    toasts = page.evaluate("[...document.querySelectorAll('#toasts .toast')].map(t => t.textContent)")
    staged = page.evaluate("fetch('/api/staged').then(r => r.text())")
    return f"toasts: {toasts}; staged: {staged[:300]}; configured: {[f['id'] for f in feeds_via_api(page) if f['configured']]}"


def apply_staged(page):
    """The page collects a firewall change; the person clicks Review & apply, then Apply with safety net, then Keep."""
    page.get_by_text("Review & apply", exact=True).first.click()
    page.wait_for_url(re.compile(r"/review"), timeout=15000)
    page.wait_for_selector("[data-testid=staged-item]", timeout=15000)
    page.get_by_role("button", name="Apply with safety net").click()
    try:
        page.wait_for_selector("[data-testid=keep-dialog]", timeout=40000)
    except Exception:
        print("after apply (no Keep dialog):", page.inner_text("body")[:500].replace("\n", " | "), flush=True)
        raise
    page.click("[data-testid=keep-dialog] [data-keep]")
    page.wait_for_function("async () => (await (await fetch('/api/staged/count')).json()).count === 0", timeout=30000)
    page.click("#rail a[data-testid=rail-firewall]")
    page.wait_for_selector("[data-testid=firewall]", timeout=30000)
    page.click("nav.tabs a:has-text('Aliases')")
    page.wait_for_selector("[data-testid=firewall-aliases]", timeout=30000)


def new_page(pw, name):
    b = getattr(pw, name).launch()
    ctx = b.new_context(ignore_https_errors=True, viewport={"width": 1440, "height": 900})
    page = ctx.new_page()
    page.set_default_timeout(8000)
    page.on("dialog", lambda d: d.accept())
    return b, page


def run(pw, name):
    tag = f"e2e{int(time.time()) % 100000}"
    # ---- the new page ------------------------------------------------------------------------------------------
    b, page = new_page(pw, name)
    login(page)
    page.click("#rail a[data-testid=rail-firewall]")
    page.wait_for_selector("[data-testid=firewall]", timeout=30000)
    page.click("nav.tabs a:has-text('Aliases')")
    page.wait_for_selector("[data-testid=firewall-aliases]", timeout=30000)
    fid = f"{tag}_new"
    ok = step("new page: the Add feed button opens the form", lambda: (page.click("[data-act=feed-new]"), page.wait_for_selector("[data-testid=feed-editor]")))
    if ok:
        ok = all([
            step("new page: field id", lambda: page.fill("#tf-id", fid)),
            step("new page: field address", lambda: page.fill("#tf-url", "https://example.org/e2e-ips.txt")),
            step("new page: field direction", lambda: page.select_option("#tf-dir", "in")),
            step("new page: field refresh hours", lambda: page.fill("#tf-h", "12")),
            step("new page: field most entries", lambda: page.fill("#tf-m", "5000")),
            step("new page: Add feed button", lambda: page.click("[data-testid=feed-editor] [data-save]")),
        ])
    if ok:
        check("new page: add reports", toast(page, "added feed"), "no toast")
        try:
            page.get_by_text("Review & apply", exact=True).first.wait_for(timeout=8000)
            staged_bar = True
        except Exception:
            staged_bar = False
        check("new page: the change is collected first (firewall changes are staged)", staged_bar, diag(page))
        apply_staged(page)
        try:
            page.wait_for_selector(f"tr[data-feed='{fid}']", state="attached")
        except Exception:
            check("new page: after Apply the feed is in the table", False, diag(page))
            raise
        mine = [f for f in feeds_via_api(page) if f["id"] == fid]
        check("new page: the server holds the feed with what was typed", len(mine) == 1 and mine[0]["direction"] == "in" and mine[0]["refresh_secs"] == 43200 and mine[0]["max_entries"] == 5000 and mine[0]["url"] == "https://example.org/e2e-ips.txt", mine)
        check("new page: direction shown in the row", page.locator(f"tr[data-feed='{fid}'] select[data-act=feed-dir]").input_value() == "in")
        page.locator(f"tr[data-feed='{fid}'] [data-act=feed-del]").click(); page.wait_for_selector("[data-testid=confirm]"); page.click("[data-testid=confirm] [data-yes]")
        check("new page: remove reports", toast(page, "removed feed"), "no toast")
        apply_staged(page)
        page.wait_for_selector(f"tr[data-feed='{fid}']", state="detached")
        check("new page: feed gone on the server", not [f for f in feeds_via_api(page) if f["id"] == fid])
    b.close()

    # ---- the old page ------------------------------------------------------------------------------------------
    b, page = new_page(pw, name)
    login(page)
    page.goto(BASE + "/firewall?ui=1")
    fid = f"{tag}_old"
    ok = step("old page: the Threat Intel tab opens", lambda: (page.click("button.tab-btn[data-tab=tab-threat]"), page.wait_for_selector("#threat-custom", state="visible")))
    if ok:
        f = "#threat-custom "
        ok = all([
            step("old page: field id", lambda: page.fill(f + "[name=id]", fid)),
            step("old page: field URL", lambda: page.fill(f + "[name=url]", "https://example.org/e2e-old.txt")),
            step("old page: field direction", lambda: page.select_option(f + "[name=direction]", "out")),
            step("old page: field refresh", lambda: page.fill(f + "[name=refresh_hours]", "6")),
            step("old page: field max entries", lambda: page.fill(f + "[name=max_entries]", "4000")),
            step("old page: Add feed button", lambda: page.click(f + "button[type=submit]")),
        ])
    if ok:
        page.wait_for_function("id => document.querySelector(`#threat-table tr[data-feed=\"${id}\"]`)", arg=fid, timeout=10000)
        mine = [x for x in feeds_via_api(page) if x["id"] == fid]
        check("old page: the server holds the feed with what was typed", len(mine) == 1 and mine[0]["direction"] == "out" and mine[0]["refresh_secs"] == 21600 and mine[0]["max_entries"] == 4000, mine)
        page.locator(f"#threat-table tr[data-feed='{fid}'] button:has-text('Remove')").click()
        page.wait_for_function("id => !document.querySelector(`#threat-table tr[data-feed=\"${id}\"]`)", arg=fid, timeout=10000)
        check("old page: feed gone on the server", not [x for x in feeds_via_api(page) if x["id"] == fid])
    b.close()


with sync_playwright() as pw:
    for name in BROWSERS:
        print(f"== {name} ==", flush=True)
        run(pw, name)
print("FAILED: " + ", ".join(failures) if failures else "ALL PASSED")
sys.exit(1 if failures else 0)
