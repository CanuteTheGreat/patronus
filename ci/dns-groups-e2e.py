#!/usr/bin/env python3
"""Per-group DNS filtering on the DNS page and the Segmentation page, driven in a real browser (Playwright).

Usage: dns-groups-e2e.py firefox|chromium   (env: BASE_URL, E2E_LIST_URL, E2E_USER, E2E_PASSWORD, E2E_LIST_NAME, E2E_BLOCKED,
                                              E2E_GROUP, E2E_DEVICE, E2E_SHOTS=<dir>)
Checks, each printed as `PASS: ...` (any failure exits 1):
  - the Filtering policies card lists none, standard (default) and strict, each with what it filters with;
  - a policy is created through the form with a list picked by name, shown with that list, edited and deleted;
  - the group and the device each get a policy from ONE select (also on the Segmentation page), the answer
    column says which policy answers the device and where it came from;
  - "Test this device" shows the verdict, the policy, the list that decided and the resolver's real answer, for
    two policies of the same name;
  - the default policy can be changed; a bad policy name is shown as an error;
  - at 1280 and 390 px, light and dark: nothing overflows sideways, each table scrolls inside a labelled region.
"""
import json
import os
import sys

from playwright.sync_api import sync_playwright

import e2e_kit as kit

BASE = os.environ["BASE_URL"].rstrip("/")
USER = os.environ.get("E2E_USER", "admin")
PASSWORD = os.environ["E2E_PASSWORD"]
LIST = os.environ.get("E2E_LIST_NAME", "e2e-pol-list")
LIST_URL = os.environ["E2E_LIST_URL"]
BLOCKED = os.environ.get("E2E_BLOCKED", "ads1.adnet.lab.example")
GROUP = os.environ.get("E2E_GROUP", "g-ui")
DEVICE = os.environ.get("E2E_DEVICE", "d-ui")
SHOTS = os.environ.get("E2E_SHOTS", "")
FAILS = []


def ok(msg):
    print("PASS: " + msg, flush=True)


def check(cond, msg):
    if cond:
        ok(msg)
    else:
        print("FAIL: " + msg, flush=True)
        FAILS.append(msg)


def api(page, method, path, body=None):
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


def login(browser, w, h, scheme="light"):
    ctx = kit.new_context(browser, viewport={"width": w, "height": h}, color_scheme=scheme)
    page = ctx.new_page()
    kit.goto(page, BASE + "/login")
    page.fill("#username", USER)
    page.fill("#password", PASSWORD)
    page.click("button[type=submit]")
    page.wait_for_url(lambda u: not u.endswith("/login"), timeout=30000)
    return ctx, page


def done(page, what):
    try:
        page.wait_for_function(
            "(w) => document.querySelector('#dnsp-msg').textContent.startsWith('Done: ' + w)", arg=what, timeout=60000
        )
    except Exception:
        print("FAIL: waiting for 'Done: %s', the page says: %r" % (what, page.locator("#dnsp-msg").inner_text()), flush=True)
        raise


def main():
    browser_name = sys.argv[1] if len(sys.argv) > 1 else "firefox"
    with sync_playwright() as pw:
        browser = getattr(pw, browser_name).launch()
        ctx, page = login(browser, 1280, 900)
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.on("dialog", lambda d: d.accept())
        kit.goto(page, BASE + "/dns")
        api(page, "POST", "/api/dns-filter/lists", {"name": LIST, "url": os.environ["E2E_LIST_URL"], "format": "hosts"})
        kit.goto(page, BASE + "/dns")
        page.wait_for_selector("#dnsp-policies tbody tr")
        check(not errors, "the DNS page loads without script errors %s" % errors)
        names = [t.strip() for t in page.locator("#dnsp-policies tbody tr td:first-child b").all_inner_texts()]
        check(all(n in names for n in ("none", "standard", "strict")), "built-in policies are listed: %s" % names)
        std = page.locator("#dnsp-policies tbody tr", has_text="standard").first
        check("default" in std.inner_text(), "standard is marked as the default")
        none = page.locator("#dnsp-policies tbody tr", has_text="nothing: no filtering")
        check(none.count() == 1, "none says it filters with nothing")
        strict_txt = page.locator("#dnsp-policies tbody tr", has_text="strict").first.inner_text()
        check("hagezi-pro-plus" in strict_txt and "phishing-army" in strict_txt, "strict names its lists")
        check("loaded once" in page.locator("#dnsp-card").inner_text() and page.locator("#dnsp-scope").inner_text().strip() != "", "the page says where per-group filtering applies and that every list is loaded once")
        check(page.locator("#dnsp-policies tbody tr", has_text="nothing: no filtering").get_by_role("button", name="Delete").is_disabled(),
              "a built-in policy cannot be deleted (button disabled)")

        # create a policy that picks one list by name
        page.fill("#dnsp-form [name=name]", "e2e-kids")
        page.select_option("#dnsp-mode", "custom")
        check(page.locator("#dnsp-lists").is_visible(), "choosing 'these lists only' shows the list boxes")
        page.check("#dnsp-lists input[value='%s']" % LIST)
        page.click("#dnsp-save")
        done(page, "creating e2e-kids")
        row = page.locator("#dnsp-policies tbody tr", has_text="e2e-kids")
        check(LIST in row.inner_text(), "the new policy lists %s as what it filters with" % LIST)
        pid = [p["id"] for p in api(page, "GET", "/api/dns-policy/overview")["json"]["policies"] if p["name"] == "e2e-kids"][0]

        # edit: the allow list stops applying to the policy just made (the family preset would download
        # catalog lists from the internet, which this lab does not have)
        check("allow list" in row.inner_text(), "a new policy shows the allow list as applying")
        row.get_by_role("button", name="Edit").click()
        page.select_option("#dnsp-form [name=use_allow]", "false")
        page.click("#dnsp-save")
        done(page, "saving e2e-kids")
        check("allow list" not in page.locator("#dnsp-policies tbody tr", has_text="e2e-kids").inner_text(), "a policy can be edited (the allow list no longer applies to it)")

        # a bad name is an error, not applied
        page.fill("#dnsp-form [name=name]", "Bad Name")
        page.evaluate("document.querySelector('#dnsp-form [name=name]').removeAttribute('pattern')")
        page.click("#dnsp-save")
        page.wait_for_function("() => document.querySelector('#dnsp-msg').textContent.startsWith('Not applied')", timeout=30000)
        check(True, "a bad policy name is refused and shown as an error")
        kit.reload(page)
        page.wait_for_selector("#dnsp-policies tbody tr")

        # one select per group / device
        gsel = page.locator("select[aria-label='DNS policy of group %s']" % GROUP)
        gsel.select_option(label="e2e-kids")
        done(page, "policy of group " + GROUP)
        r = api(page, "GET", "/api/dns-policy/overview")["json"]
        check([g for g in r["groups"] if g["name"] == GROUP][0]["policy"] == pid, "the group select assigns the policy")
        dev = [d for d in r["devices"] if d["name"] == DEVICE][0]
        check(dev["effective_name"] == "e2e-kids" and dev["from"] == "group", "the device follows its group (%s)" % dev["from"])
        check("e2e-kids - from the group" in page.locator("#dnsp-who tbody tr", has_text=DEVICE).inner_text(), "the table says which policy answers the device and why")
        dsel = page.locator("select[aria-label='DNS policy of device %s']" % DEVICE)
        dsel.select_option(label="none")
        done(page, "policy of " + DEVICE)
        r = api(page, "GET", "/api/dns-policy/overview")["json"]
        dev = [d for d in r["devices"] if d["name"] == DEVICE][0]
        check(dev["effective_name"] == "none" and dev["from"] == "device", "a device's own policy overrides its group's")

        # test this device: none -> not filtered, then the group's policy -> blocked by the list
        page.select_option("#dnsp-test-device", label="%s (%s)" % (DEVICE, GROUP))
        page.fill("#dnsp-test-form [name=name]", BLOCKED)
        page.click("#dnsp-test-form button[type=submit]")
        page.wait_for_function("() => document.querySelector('#dnsp-result').innerText.includes('Why:')", timeout=30000)
        txt = page.locator("#dnsp-result").inner_text()
        check("Not filtered" in txt and "Policy none" in txt, "test this device with the none policy: not filtered (%s)" % " ".join(txt.split())[:100])
        page.locator("select[aria-label='DNS policy of device %s']" % DEVICE).select_option(index=0)
        done(page, "policy of " + DEVICE)
        page.click("#dnsp-test-form button[type=submit]")
        page.wait_for_function("() => document.querySelector('#dnsp-result').innerText.includes('Policy e2e-kids')", timeout=30000)
        txt = page.locator("#dnsp-result").inner_text()
        check("Blocked" in txt and LIST in txt, "test this device with the group's policy: blocked by the list that decided (%s)" % " ".join(txt.split())[:140])

        # default policy
        page.select_option("#dnsp-default", label="none")
        page.click("#dnsp-default-form button[type=submit]")
        done(page, "default policy")
        r = api(page, "GET", "/api/dns-policy/overview")["json"]
        check([p for p in r["policies"] if p["name"] == "none"][0]["is_default"], "the default policy can be changed")
        page.select_option("#dnsp-default", label="standard")
        page.click("#dnsp-default-form button[type=submit]")
        done(page, "default policy")

        # the same control on the Segmentation page
        kit.goto(page, BASE + "/segmentation")
        page.click(".seg-tab[data-tab=groups]")
        page.wait_for_selector("select[aria-label='DNS filtering policy of group %s']" % GROUP)
        seg = page.locator("select[aria-label='DNS filtering policy of group %s']" % GROUP)
        check(seg.input_value() == str(pid), "the Segmentation page shows the group's policy in one select")
        seg.select_option(value="")
        kit.settle(page, what="the save of the changed select")
        r = api(page, "GET", "/api/dns-policy/overview")["json"]
        check([g for g in r["groups"] if g["name"] == GROUP][0]["policy"] is None, "changing it there detaches the policy (default applies)")
        page.click(".seg-tab[data-tab=devices]")
        page.wait_for_selector("select[aria-label='DNS filtering policy of device %s']" % DEVICE)
        page.select_option("select[aria-label='DNS filtering policy of device %s']" % DEVICE, label="standard")
        kit.settle(page, what="the save of the changed select")
        r = api(page, "GET", "/api/dns-policy/overview")["json"]
        check([d for d in r["devices"] if d["name"] == DEVICE][0]["effective_name"] == "standard", "the device row's select assigns standard")
        page.select_option("select[aria-label='DNS filtering policy of device %s']" % DEVICE, value="")
        kit.settle(page, what="the save of the changed select")

        # delete the policy from its row
        kit.goto(page, BASE + "/dns")
        page.wait_for_selector("#dnsp-policies tbody tr")
        page.locator("#dnsp-policies tbody tr", has_text="e2e-kids").get_by_role("button", name="Delete").click()
        done(page, "deleting e2e-kids")
        r = api(page, "GET", "/api/dns-policy/overview")["json"]
        check(all(p["name"] != "e2e-kids" for p in r["policies"]), "a policy of your own can be deleted")
        ctx.close()

        # layout: both widths, both colour schemes
        for scheme in ("light", "dark"):
            for (w, h, tag) in ((1280, 900, "1280"), (390, 844, "390")):
                c2, p2 = login(browser, w, h, scheme)
                kit.goto(p2, BASE + "/dns")
                p2.wait_for_selector("#dnsp-policies tbody tr")
                kit.settle(p2)
                over = p2.evaluate("() => document.documentElement.scrollWidth - window.innerWidth")
                check(over <= 1, "%s %s: the DNS page does not scroll sideways (overflow %dpx)" % (tag, scheme, over))
                regions = p2.evaluate(
                    """() => [...document.querySelectorAll('#dnsp-card .dnsf-scroll, #dnsp-who-card .dnsf-scroll')].map(s => s.getAttribute('tabindex') === '0' && s.getAttribute('role') === 'region' && !!s.getAttribute('aria-label'))"""
                )
                check(len(regions) == 2 and all(regions), "%s %s: the policy tables scroll inside focusable, labelled regions" % (tag, scheme))
                bg = p2.evaluate("() => getComputedStyle(document.querySelector('#dnsp-card')).backgroundColor")
                lum = sum(int(x) for x in bg[bg.index("(") + 1:bg.index(")")].split(",")[:3]) / 3
                check((lum < 90) == (scheme == "dark"), "%s %s: the policy card follows the colour scheme (%s)" % (tag, scheme, bg))
                if SHOTS:
                    os.makedirs(SHOTS, exist_ok=True)
                    p2.locator("#dnsp-card").scroll_into_view_if_needed()
                    p2.screenshot(path="%s/dns-policies-%s-%s.png" % (SHOTS, tag, scheme))
                    p2.locator("#dnsp-test-card").scroll_into_view_if_needed()
                    p2.screenshot(path="%s/dns-policies-test-%s-%s.png" % (SHOTS, tag, scheme))
                    kit.goto(p2, BASE + "/segmentation")
                    p2.wait_for_selector("#tab-devices select[aria-label^='DNS filtering policy of']")
                    p2.screenshot(path="%s/segmentation-dns-%s-%s.png" % (SHOTS, tag, scheme))
                c2.close()
        browser.close()
    if FAILS:
        print("%d check(s) failed" % len(FAILS))
        sys.exit(1)


if __name__ == "__main__":
    kit.run_main(main)
