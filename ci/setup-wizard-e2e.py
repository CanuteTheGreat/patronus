#!/usr/bin/env python3
"""First-run setup wizard (/setup) driven in a real browser (Playwright). Claim C1710.

Against a running patronus-web whose store has never completed the wizard:
  1. the dashboard shows the "not set up yet" banner, and it STAYS when a firewall rule is added (only the wizard or
     "skip" ends it);
  2. the wizard has six steps plus a review (Welcome, General, Time, WAN, LAN, Password, Review); Back/Next work and a
     step with bad input refuses to go on;
  3. host name fw1, domain lab.example, time zone America/Los_Angeles and an NTP server are typed in and applied;
     the review lists them; Apply stores them through the same settings as the System and NTP pages (read back by API);
  4. the banner is gone afterwards and the dashboard header shows the new host name;
  5. an invalid time zone is refused with a readable sentence and nothing is stored;
  6. at phone width the wizard does not scroll sideways; no JavaScript error.

Usage: BASE_URL=https://192.0.2.1:8443 E2E_USER=admin E2E_PASSWORD=... E2E_WAN_IF=rtr-wan E2E_LAN_IF=rtr-lan
       [E2E_WAN_CIDR=203.0.113.2/24] [SHOT_DIR=dir] setup-wizard-e2e.py [firefox,chromium]
"""
import json
import os
import sys

from playwright.sync_api import sync_playwright

import e2e_kit as kit

BASE = os.environ.get("BASE_URL", "https://localhost:8443").rstrip("/")
USER = os.environ["E2E_USER"]
PASSWORD = os.environ["E2E_PASSWORD"]
WAN_IF = os.environ.get("E2E_WAN_IF", "")
LAN_IF = os.environ.get("E2E_LAN_IF", "")
WAN_CIDR = os.environ.get("E2E_WAN_CIDR", "")
SHOTS = os.environ.get("SHOT_DIR", "")
failures = []


def check(name, ok, detail: object = ""):
    print(("PASS" if ok else "FAIL") + ": " + name + ("" if ok else "  " + str(detail)[:600]), flush=True)
    if not ok:
        failures.append(name)


def api(page, path, method="GET", body=None):
    r = page.evaluate(
        """async ([p, m, b]) => { const r = await fetch(p, {method: m, credentials: 'same-origin',
             headers: b ? {'content-type': 'application/json'} : {}, body: b ? JSON.stringify(b) : undefined});
             return {status: r.status, body: await r.text()}; }""",
        [path, method, body],
    )
    try:
        r["json"] = json.loads(r["body"])
    except ValueError:
        r["json"] = None
    return r


def banner_visible(page):
    kit.settle(page, what="the setup banner")
    return page.locator("#setup-banner").is_visible()


def shot(page, name):
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        page.screenshot(path=os.path.join(SHOTS, name + ".png"))


def run(p, kind):
    browser = getattr(p, kind).launch(headless=True)
    ctx = kit.new_context(browser, viewport={"width": 1440, "height": 900})
    page = ctx.new_page()
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)) if not any(k in str(e).lower() for k in ("aborted", "networkerror")) else None)  # a fetch cut by navigation is not a bug
    tag = f"[{kind}] "

    kit.goto(page, BASE + "/login")
    page.fill("#username", USER)
    page.fill("#password", PASSWORD)
    page.click("button[type=submit]")
    page.wait_for_url(lambda u: not u.endswith("/login"), timeout=30000)

    # 1. banner before, and it survives an unrelated change
    kit.goto(page, BASE + "/")
    check(tag + "first run: the dashboard shows the not-set-up banner", banner_visible(page))
    shot(page, "after-gap4-banner-1440")
    st = api(page, "/api/setup/status")["json"]
    check(tag + "status says not completed", st and st["completed"] is False, st)
    r = api(page, "/api/firewall/rules", "POST", {
        "name": "e2e-wizard-keeps-banner", "action": "accept", "chain": "forward", "interface": "", "interface_out": None,
        "ip_version": "any", "protocol": "tcp", "source": "", "destination": "", "port": "8443", "schedule": None,
        "description": "", "gateway": None, "log": False, "enabled": True})
    check(tag + "a user firewall rule can be added", r["status"] in (200, 201), r["body"][:200])
    kit.goto(page, BASE + "/")
    check(tag + "the banner stays after a firewall rule was added (only the wizard ends it)", banner_visible(page))

    # 2. walk the wizard
    kit.goto(page, BASE + "/setup")
    page.wait_for_selector("#setup-form")
    page.wait_for_selector("#wan-static", state="attached")
    page.wait_for_function("document.querySelector('[name=wan_interface]').options.length > 0")
    page.wait_for_selector("#wz-steps li")
    steps = page.locator("#wz-steps li")
    titles = [t.strip() for t in steps.all_inner_texts()]
    check(tag + "the wizard lists seven steps", len(titles) == 7 and "Welcome" in titles[0] and "Review" in titles[-1], titles)
    check(tag + "step 1 is the welcome text with Next but no Back or Apply",
          page.locator("#wz-welcome").is_visible() and not page.locator("#wz-back").is_visible()
          and not page.locator("#wz-apply").is_visible())
    shot(page, "after-gap4-wizard-welcome-1440")
    page.click("#wz-next")
    check(tag + "Next shows the General step", page.locator("#wz-general").is_visible())
    page.click("#wz-back")
    check(tag + "Back returns to the welcome step", page.locator("#wz-welcome").is_visible())
    page.click("#wz-next")
    page.fill("[name=hostname]", "fw1")
    page.fill("[name=domain]", "lab.example")
    page.fill("[name=timezone]", "America/Los_Angeles")
    shot(page, "after-gap4-wizard-general-1440")
    page.click("#wz-next")
    page.fill("[name=ntp_servers]", "198.51.100.77")
    page.click("#wz-next")
    check(tag + "the WAN step is shown", page.locator("#wz-wan").is_visible())
    if WAN_IF:
        page.select_option("[name=wan_interface]", WAN_IF)
    if WAN_CIDR:
        page.select_option("[name=wan_mode]", "static")
        page.fill("[name=wan_ipv4]", WAN_CIDR)
    page.click("#wz-next")
    check(tag + "the LAN step is shown", page.locator("#wz-lan").is_visible())
    if LAN_IF:
        page.select_option("[name=lan_interface]", LAN_IF)
    page.uncheck("[name=dhcp]")
    lan_addr = page.input_value("[name=lan_ipv4]")
    shot(page, "after-gap4-wizard-lan-1440")
    page.click("#wz-next")
    check(tag + "the password step is optional", page.locator("#wz-pass").is_visible())
    page.fill("[name=new_password]", "only-half-filled-1")
    page.click("#wz-next")
    check(tag + "a half-filled password step refuses to go on",
          page.locator("#wz-pass").is_visible() and "both" in page.locator("#setup-result").inner_text(),
          page.locator("#setup-result").inner_text())
    page.fill("[name=new_password]", "")
    page.click("#wz-next")
    check(tag + "the review step shows Apply", page.locator("#wz-apply").is_visible())
    review = page.locator("#wz-review").inner_text()
    check(tag + "the review lists what will change",
          all(x in review for x in ("fw1", "lab.example", "America/Los_Angeles", "198.51.100.77")), review)
    shot(page, "after-gap4-wizard-review-1440")
    page.check("[name=force]")
    page.click("#wz-apply")
    page.wait_for_function("document.getElementById('setup-result').innerText.startsWith('Applied')", timeout=60000)
    out = page.locator("#setup-result").inner_text()
    check(tag + "the page reports what was applied", "general" in out and "ntp" in out, out)
    shot(page, "after-gap4-wizard-applied-1440")

    # 3. real effect through the System / NTP settings
    g = api(page, "/api/system/general")["json"]["settings"]
    check(tag + "host name, domain and time zone are stored as the System page reads them",
          g["hostname"] == "fw1" and g["domain"] == "lab.example" and g["timezone"] == "America/Los_Angeles", g)
    n = api(page, "/api/ntp")["json"]["settings"]
    check(tag + "the NTP server is stored as the NTP page reads it", "198.51.100.77" in n["servers"], n["servers"])
    st = api(page, "/api/setup/status")["json"]
    check(tag + "status now says completed", st["completed"] is True, st)
    kit.goto(page, BASE + "/")
    check(tag + "the banner is gone", not banner_visible(page))
    kit.goto(page, BASE + "/system")
    check(tag + "the System page form shows the new host name",
          page.input_value("#general-form [name=hostname]") == "fw1")

    # 4. refused input
    kit.goto(page, BASE + "/setup")
    page.wait_for_function("document.querySelector('[name=wan_interface]').options.length > 0")
    for _ in range(6):
        page.click("#wz-next")
    r = api(page, "/api/setup/apply", "POST", {
        "wan_interface": WAN_IF or page.input_value("[name=wan_interface]"), "lan_interface": LAN_IF or page.input_value("[name=lan_interface]"),
        "lan_ipv4": lan_addr, "dhcp": False, "force": True, "timezone": "Mars Olympus"})
    check(tag + "an unknown time zone is refused with a readable sentence",
          r["status"] == 400 and "Nothing was changed" in r["body"], r["body"][:300])
    g = api(page, "/api/system/general")["json"]["settings"]
    check(tag + "the refused request changed nothing", g["timezone"] == "America/Los_Angeles", g)

    # 5. phone width
    page.set_viewport_size({"width": 390, "height": 844})
    kit.goto(page, BASE + "/setup")
    page.wait_for_selector("#setup-form")
    kit.settle(page, what="the wizard")
    check(tag + "at phone width the wizard does not scroll sideways",
          page.evaluate("() => document.documentElement.scrollWidth <= document.documentElement.clientWidth + 1"))
    shot(page, "after-gap4-wizard-390")
    page.click("#wz-next")
    shot(page, "after-gap4-wizard-general-390")
    check(tag + "no JavaScript error", not errors, errors)
    browser.close()


with sync_playwright() as p:
    for k in (sys.argv[1] if len(sys.argv) > 1 else "chromium").split(","):
        run(p, k)
print(("FAILED: " + ", ".join(failures)) if failures else "PASS setup-wizard-e2e", flush=True)
sys.exit(1 if failures else 0)
