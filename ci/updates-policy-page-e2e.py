#!/usr/bin/env python3
"""Browser e2e of System > Updates, track and update policy (UI v2), on a real install.

Fixture (the CI/lab script prepares it; see ci/updates-policy-fixture.sh): installed Patronus 0.3.4 (PATRONUS_VDB), a synced overlay
holding 0.3.1, 0.3.2, 0.4.0_rc1 and a daily build 0.4.0_p20261223xxxx, so the tracks are Stable 0.3.2 (behind the installed
version), Testing 0.4.0_rc1 and Daily 0.4.0_p..., and an update.status that says the last automatic update was rolled back.
  1. the page shows only tracks that exist, each with its newest version and date; Stable is behind the installed version and
     says that nothing is downgraded;
  2. Updates None shows the exact warning; In-series and All do not; In-series on Testing says the 0.4 series is shown, not installed;
  3. the window start/end and "your device starts at HH:MM" (the device offset); a save changes only what was changed (the track
     stays) and survives a reload;
  4. the rolled-back report names what got worse; last check, last result, next run and reboot needed are there;
  5. an operator (read-only for settings) sees the page but cannot save;
  6. no sideways scroll at 390 px; screenshots at 1440 and 390 wide.
Usage: BASE_URL=https://host:8443 E2E_USER=admin E2E_PASSWORD=... [E2E_SHOTS=dir] updates-policy-page-e2e.py [chromium,firefox]
"""
import json
import os
import sys

from playwright.sync_api import sync_playwright

BASE = os.environ.get("BASE_URL", "https://localhost:8443").rstrip("/")
USER = os.environ["E2E_USER"]
PASSWORD = os.environ["E2E_PASSWORD"]
SHOTS = os.environ.get("E2E_SHOTS", "")
BROWSERS = (sys.argv[1] if len(sys.argv) > 1 else "chromium").split(",")
NONE_WARNING = "Nothing is installed and nothing is checked automatically. Check and Update still work when you press them. Security fixes will not arrive."
failures = []


def check(name, ok, detail=""):
    print(("PASS" if ok else "FAIL") + ": " + name + ("" if ok else "  " + str(detail)[:500]), flush=True)
    if not ok:
        failures.append(name)


def shot(page, name, height=2300):
    """The page scrolls inside the shell, so show it all by making the window tall for the picture."""
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        w = page.viewport_size["width"]
        h0 = page.viewport_size["height"]
        page.set_viewport_size({"width": w, "height": height})
        # the tall window is only for the picture: leave out the phone tab bar and the build line under the shell
        page.evaluate("""() => { const t = document.getElementById('tabbar'); if (t) t.style.display = 'none';
            for (const e of document.body.children) { if ((e.innerText || '').trim().startsWith('Patronus ') && !e.querySelector('#main')) e.style.display = 'none'; } }""")
        page.wait_for_timeout(400)
        page.screenshot(path=os.path.join(SHOTS, name + ".png"))
        page.set_viewport_size({"width": w, "height": h0})


def ready(page):
    page.wait_for_selector("[data-testid=system-updates]")
    page.wait_for_function("!document.querySelector('[data-testid=system-updates]').hasAttribute('aria-busy')", timeout=30000)
    page.wait_for_selector("[data-testid=settings-card]", timeout=15000)


def api(page, method, path, body=None):
    return page.evaluate(
        """async ([m, p, b]) => { const r = await fetch(p, {method: m, credentials: 'same-origin', headers: {'Content-Type': 'application/json'}, body: b ? JSON.stringify(b) : undefined});
                                  let d = null; try { d = await r.json(); } catch (e) {} return {status: r.status, data: d}; }""",
        [method, path, body],
    )


def login(page, user, pw):
    page.goto(BASE + "/?ui=2")
    page.wait_for_selector("#loginform", timeout=15000)
    page.fill("#u", user)
    page.fill("#p", pw)
    page.click("#go")
    page.wait_for_selector("[data-testid=overview] .hero", timeout=30000)


def open_page(page):
    page.goto(BASE + "/system/updates?ui=2")
    ready(page)


def save_and_settle(page):
    """Press Save; when the router stages changes, review and apply them."""
    page.click("[data-testid=save-settings]")
    page.wait_for_timeout(900)
    if page.locator("[data-testid=pending-bar]").count():
        page.click("[data-testid=review-link]")
        page.wait_for_selector("[data-testid=apply]")
        page.click("[data-testid=apply]")
        page.wait_for_timeout(800)
        if page.locator("[data-keep]").count():
            page.click("[data-keep]")
            page.wait_for_timeout(500)
    open_page(page)


def text_now(page):
    return page.inner_text("#main")


def run(pw, name):
    b = getattr(pw, name).launch()
    ctx = b.new_context(ignore_https_errors=True, viewport={"width": 1440, "height": 900})
    page = ctx.new_page()
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" and "favicon" not in m.text and "Failed to load resource" not in m.text else None)
    page.on("dialog", lambda d: d.dismiss())
    login(page, USER, PASSWORD)
    api(page, "PUT", "/api/system/updates/policy", {"track": "stable", "updates": "none", "window_start": "03:00", "window_end": "05:00"})  # a known start, whichever browser ran before
    open_page(page)
    text = page.inner_text("#main")
    check("page loads without a script error", not errors, errors)
    check("page title is Updates", "Updates" in text)

    # 1. tracks: only those that exist, each with newest version and date
    tracks = page.eval_on_selector_all("input[name=trk]", "els => els.map(e => e.value)")
    check("Track: Stable, Testing and Daily are offered (the fixture has all three)", tracks == ["stable", "testing", "daily"], tracks)
    check("Track: Stable shows its newest version", "0.3.2" in page.inner_text("[data-testid=settings-card]"))
    check("Track: Testing shows the release candidate", "0.4.0_rc1" in page.inner_text("[data-testid=settings-card]"))
    check("Track: a date is shown next to the version", "2026-" in page.inner_text("[data-testid=settings-card]"))
    check("Track: the selected track is the stored one (stable)", page.is_checked("[data-testid=track-stable]"))
    behind = page.locator("[data-testid=track-behind]")
    check("Track: Stable is behind the installed 0.3.4 and the page says nothing is downgraded",
          behind.count() == 1 and "Staying on 0.3.4 until this track passes it (no downgrade)" in behind.inner_text(), behind.all_inner_texts())
    page.click("[data-testid=track-testing]")
    check("Track: Testing is not behind, so the note goes away", page.locator("[data-testid=track-behind]").count() == 0)

    # 2. the policy words
    page.click("[data-testid=policy-none]")
    w = page.locator("[data-testid=none-warning]")
    check("Updates None: the exact warning", w.count() == 1 and w.inner_text().strip() == NONE_WARNING, w.all_inner_texts())
    page.click("[data-testid=policy-in-series]")
    check("Updates In-series: no warning", page.locator("[data-testid=none-warning]").count() == 0)
    page.click("[data-testid=policy-all]")
    check("Updates All: no warning", page.locator("[data-testid=none-warning]").count() == 0)
    page.click("[data-testid=policy-in-series]")
    check("the three policies are None, In-series and All, in that order",
          page.eval_on_selector_all("input[name=pol]", "els => els.map(e => e.value)") == ["none", "in-series", "all"])

    # 3. a save changes only what changed: policy + window, track stays stable
    page.click("[data-testid=track-stable]")
    page.fill("[data-testid=window-start]", "02:00")
    page.fill("[data-testid=window-end]", "05:00")
    page.dispatch_event("[data-testid=window-end]", "change")
    check("Save is enabled once something changed", page.is_enabled("[data-testid=save-settings]"))
    save_and_settle(page)
    s = api(page, "GET", "/api/system/updates/settings")["data"]
    check("Saved: policy In-series, track still Stable, window 02:00-05:00",
          s["settings"]["policy"] == "in-series" and s["settings"]["track"] == "stable" and s["settings"]["window_start"] == "02:00" and s["settings"]["window_end"] == "05:00", s["settings"])
    ds = page.locator("[data-testid=device-start]").inner_text()
    check("The device's own start time is shown (your device starts at HH:MM)", "Your device starts at " in ds, ds)
    check("The page survives a reload with the saved values", page.is_checked("[data-testid=policy-in-series]") and page.input_value("[data-testid=window-start]") == "02:00")
    # a track change on its own, then the series note for In-series on Testing
    page.click("[data-testid=track-testing]")
    save_and_settle(page)
    note = page.locator("[data-testid=series-note]")
    check("In-series on Testing: the 0.4 series is shown, not installed",
          note.count() == 1 and "new series (0.4)" in note.inner_text() and "shown, not installed: Updates is In-series" in note.inner_text(), note.all_inner_texts())
    s = api(page, "GET", "/api/system/updates/settings")["data"]
    check("Track Testing is stored and the policy did not move", s["settings"]["track"] == "testing" and s["settings"]["policy"] == "in-series", s["settings"])
    # a track that does not exist is refused by the API (the page never offers it)
    r = api(page, "PUT", "/api/system/updates/policy", {"track": "nightly"})
    check("API: an unknown track is refused", r["status"] == 400, r)

    # 4. status
    st = page.inner_text("[data-testid=status-card]")
    for word in ("Installed", "Last check", "Last result", "Next run", "Reboot needed"):
        check(f"Status shows: {word}", word in st, st[:300])
    rb = page.locator("[data-testid=rolled-back]")
    check("The rolled-back report is there and names what got worse",
          rb.count() == 1 and "rolled back" in rb.inner_text() and "DNS" in rb.inner_text(), rb.all_inner_texts())
    if api(page, "GET", "/api/system/updates/settings")["data"]["portage"]:
        check("The buttons Check now and Update now exist", page.locator("[data-testid=check-now]").count() == 1 and page.locator("[data-testid=install-patronus]").count() == 1)
    else:  # a box without Portage: the page says so instead of offering buttons that cannot work
        check("Without Portage the page says it cannot update from here, and offers no dead buttons", "no package manager" in text_now(page) and page.locator("[data-testid=check-now]").count() == 0)
    shot(page, "updates-desktop")

    # 5. an operator may look, not save
    pwd = "Oper-Passw0rd-" + str(os.getpid())
    made = api(page, "POST", "/api/system/users", {"username": "e2e-op-" + name, "password": pwd, "role": "operator"})
    if made["status"] in (200, 201):
        ctx2 = b.new_context(ignore_https_errors=True, viewport={"width": 1440, "height": 900})
        p2 = ctx2.new_page()
        login(p2, "e2e-op-" + name, pwd)
        open_page(p2)
        check("A read-only account sees the page but Save is disabled", p2.is_disabled("[data-testid=save-settings]"))
        r = api(p2, "PUT", "/api/system/updates/policy", {"updates": "none"})
        check("A non-admin PUT is refused", r["status"] == 403, r)
        ctx2.close()
    else:
        check("could create an operator account for the permission check", False, made)
    ctx.close()

    # 6. phone
    ctx = b.new_context(ignore_https_errors=True, viewport={"width": 390, "height": 844}, device_scale_factor=2)
    page = ctx.new_page()
    login(page, USER, PASSWORD)
    open_page(page)
    over = page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
    check("Phone (390 px): no sideways scroll", over <= 0, over)
    check("Phone: the controls are all there", page.locator("[data-testid=track-stable]").count() == 1 and page.locator("[data-testid=window-start]").count() == 1)
    ctx.close()
    # the pictures: the top of the page, then the window settings (the shell scrolls inside the page)
    ctx = b.new_context(ignore_https_errors=True, viewport={"width": 390, "height": 844}, device_scale_factor=2)
    page = ctx.new_page()
    login(page, USER, PASSWORD)
    open_page(page)
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        page.screenshot(path=os.path.join(SHOTS, "updates-phone.png"))
    ctx.close()
    b.close()


with sync_playwright() as pw:
    for n in BROWSERS:
        run(pw, n)
print("FAILED: " + (", ".join(failures) if failures else "none"))
sys.exit(1 if failures else 0)
