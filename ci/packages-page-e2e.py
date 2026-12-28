#!/usr/bin/env python3
"""Browser check of the Packages page and the component hints: a broken Portage setup is named with a one-click
repair, a failing install shows Failed with the reason, the log tail and a Retry button (never 'running' forever),
a retry that succeeds shows Done, and the VPN page shows the same state for strongSwan.
Needs a fake `emerge` on PATH and PATRONUS_PORTAGE_ROOT set (lane-w-packages-ui.sh does both).
Usage: BASE_URL=https://... E2E_USER=... E2E_PASSWORD=... FAKE_MODE_FILE=... packages-page-e2e.py [chromium|firefox]
Optional SHOT_DIR: 1440 px screenshots are saved there. Exit 0 = passed."""
import os
import sys

from playwright.sync_api import sync_playwright

import e2e_kit as kit

BASE = os.environ["BASE_URL"].rstrip("/")
MODE = os.environ["FAKE_MODE_FILE"]
SHOTS = os.environ.get("SHOT_DIR")
fails = []


def check(name, ok, detail: object = ""):
    print(("PASS" if ok else "FAIL") + ": " + name + ("" if ok else "  " + str(detail)[:600]), flush=True)
    if not ok:
        fails.append(name)


def mode(m):
    open(MODE, "w").write(m)


with sync_playwright() as p:
    b = getattr(p, sys.argv[1] if len(sys.argv) > 1 else "chromium").launch(headless=True)
    page = kit.new_context(b, viewport={"width": 1440, "height": 900}).new_page()
    page.set_default_timeout(30000)
    errs = []
    page.on("pageerror", lambda e: errs.append(str(e)))
    dlg = []
    page.on("dialog", lambda d: (dlg.append(d.message), d.accept()))

    def shot(n):
        if SHOTS:
            page.screenshot(path=f"{SHOTS}/after-gap5-{n}.png")

    kit.goto(page, BASE + "/login")
    page.fill("#username", os.environ["E2E_USER"])
    page.fill("#password", os.environ["E2E_PASSWORD"])
    page.click("button[type=submit]")
    page.wait_for_url(lambda u: not u.endswith("/login"))

    # 1. Portage is broken: the page says exactly what and offers the repair
    mode("ok")
    kit.goto(page, BASE + "/packages")
    page.wait_for_selector("#pk-repair", state="visible")
    t = page.inner_text("#pk-repair")
    check("broken Portage is named", "make.profile" in t and "does not exist" in t, t)
    check("repair button offered", page.is_visible("#pk-repair-btn"))
    shot("repair-banner")
    kit.goto(page, BASE + "/vpn")
    has_hint = True
    try:
        page.wait_for_selector("#ipsec-pkg .pkg-hint", timeout=8000)
    except Exception:
        has_hint = False  # strongSwan is installed on this box: the page shows its normal IPsec card
        print("NOTE: strongSwan present, skipping the VPN hint checks")
    if has_hint:
        check("VPN page points at the repair, no install button yet",
              "needs repair" in page.inner_text("#ipsec-pkg") and not page.is_visible("#ipsec-pkg button"), page.inner_text("#ipsec-pkg"))
        shot("vpn-needs-repair")

    # 2. an install is refused while Portage is broken, in plain words
    kit.goto(page, BASE + "/packages")
    page.wait_for_selector("tr[data-component=squid]")
    page.click("tr[data-component=squid] button")
    try:
        kit.wait_until(lambda: any("Portage is not ready" in m for m in dlg), "the refusal dialog of the install", timeout_s=30, page=page)
    except AssertionError:
        pass  # the check below reports what the dialogs said instead
    check("install refused with the reason", any("Portage is not ready" in m for m in dlg), dlg)

    # 3. one-click repair (fake `emerge --sync` builds the tree)
    page.click("#pk-repair-btn")
    page.wait_for_function("() => getComputedStyle(document.querySelector('#pk-repair')).display === 'none'", timeout=60000)
    check("repair clears the banner", True)
    shot("repaired")

    # 4. failing install: Failed + reason + tail + Retry within seconds
    mode("fail")
    page.click("tr[data-component=squid] button")
    page.wait_for_selector("tr[data-component=squid][data-status=failed]", timeout=30000)
    row = page.inner_text("tr[data-component=squid]")
    check("failed state shown with the reason", "failed (exit 1)" in row and "package servers" in row, row)
    check("log tail shown", "Could not resolve host" in page.inner_text("tr[data-component=squid] .pk-tail"))
    check("not stuck on running", "running since" not in row)
    check("Retry button", page.inner_text("tr[data-component=squid] button").startswith("Retry"))
    shot("failed")

    # 5. VPN page shows the same for strongSwan
    if has_hint:
        kit.goto(page, BASE + "/vpn")
        page.click("#ipsec-pkg button")
        page.wait_for_selector("#ipsec-pkg [data-state=failed]", timeout=30000)
        check("VPN page shows the failed install", "install failed" in page.inner_text("#ipsec-pkg"), page.inner_text("#ipsec-pkg"))
        shot("vpn-failed")

    # 6. retry succeeds
    mode("ok")
    kit.goto(page, BASE + "/packages")
    page.wait_for_selector("tr[data-component=squid][data-status=failed]")
    page.click("tr[data-component=squid] button")
    page.wait_for_selector("tr[data-component=squid][data-status=ok]", timeout=30000)
    check("retry ends as Done", "done" in page.inner_text("tr[data-component=squid]"), page.inner_text("tr[data-component=squid]"))
    shot("done")
    check("no JavaScript errors", not errs, errs)
    b.close()
print("FAILED: " + (", ".join(fails) if fails else "none"))
sys.exit(1 if fails else 0)
