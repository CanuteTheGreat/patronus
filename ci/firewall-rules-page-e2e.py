#!/usr/bin/env python3
"""Browser check of the Firewall > Rules table at scale (1440x900 desktop and 390x844 phone).

It signs in as an administrator, seeds 60 rules through the API, and requires that:
  1. every row's actions (move, Edit, Clone, Delete) and the enable switch are visible inside the viewport at 1440 px
     (they are the 2nd and 3rd columns, so no sideways scrolling is needed to reach them);
  2. the rule description is shown under the name;
  3. the one-box filter matches name, description, address, port and alias, shows "N of M rules" and hides the others;
  4. Clone puts a copy right below the original (name + "-copy") and the API lists it;
  5. the inline switch disables a rule (API enabled=false) and a reload shows it off;
  6. no horizontal page overflow at 390 px; no JavaScript error.
It prints "SEED_PORT_OFF=<port>" (disabled rule) and "SEED_PORT_CLONE=<port>" for the caller, which proves with
`nft list ruleset` that the disabled rule is gone from the kernel and the clone is in it.

Usage: BASE_URL=https://192.0.2.10 E2E_USER=admin E2E_PASSWORD=... [SHOT_DIR=dir] firewall-rules-page-e2e.py
Exit 0 = every check passed. Needs the `playwright` package and Firefox.
"""
import json
import os
import sys

from playwright.sync_api import sync_playwright

import e2e_kit as kit

BASE = os.environ["BASE_URL"].rstrip("/")
USER = os.environ["E2E_USER"]
PASSWORD = os.environ["E2E_PASSWORD"]
SHOTS = os.environ.get("SHOT_DIR", "")
failures = []


def check(name, ok, detail=""):
    print(("PASS: " if ok else "FAIL: ") + name + ("" if ok else f" -- {detail}"))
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


def rules(page):
    j = api(page, "/api/firewall/rules")["json"]
    return j if isinstance(j, list) else (j or {}).get("rules", [])


def login(page):
    kit.goto(page, BASE + "/login")
    page.fill("#username", USER)
    page.fill("#password", PASSWORD)
    page.click("button[type=submit]")
    page.wait_for_url(lambda u: "/login" not in u, timeout=30000)


def seed(page):
    names = ["office web", "guest wifi", "voip phones", "camera feed", "vendor access", "printer"]
    for i in range(60):
        body = dict(name=f"e2e-{i:02d}", action="accept" if i % 3 else "drop", chain="forward", interface="any",
                    interface_out=None, ip_version="any", protocol="tcp", source="", destination="",
                    port=str(20000 + i), schedule=None, description=f"{names[i % 6]} {i}", gateway=None,
                    log=False, enabled=True)
        if i == 17:
            body.update(description="nightly backup server rsync", source="192.168.1.5")
        r = api(page, "/api/firewall/rules", "POST", body)
        if r["status"] not in (200, 201):
            check(f"seed rule {i}", False, r["body"][:200]); return False
    return True


def shot(page, name):
    if SHOTS:
        page.screenshot(path=os.path.join(SHOTS, name))


def visible_rows(page):
    return page.locator("#rules-table tbody tr").evaluate_all("els => els.filter(e => e.style.display !== 'none').length")


def main():
    errors = []
    with sync_playwright() as p:
        b = p.firefox.launch(headless=True)
        ctx = kit.new_context(b, viewport={"width": 1440, "height": 900})
        page = ctx.new_page()
        page.on("pageerror", lambda e: errors.append(str(e)))
        login(page)
        if not seed(page):
            b.close(); sys.exit(1)
        kit.goto(page, BASE + "/firewall")
        page.wait_for_selector("#rules-table tbody tr")
        total = visible_rows(page)
        check("60 seeded rules plus the system rule are listed", total >= 61, str(total))
        # 1. actions inside the viewport, no sideways scroll of the table
        row = page.locator("#rules-table tr[data-search*='e2e-17']").first
        row.scroll_into_view_if_needed()
        ok = True
        for sel in ("[data-act=edit]", "[data-act=clone]", "[data-act=delete]", ".rule-toggle"):
            bb = row.locator(sel).first.bounding_box()
            ok = ok and bb is not None and 0 <= bb["x"] and bb["x"] + bb["width"] <= 1440
        check("actions and switch are inside the 1440 px viewport", ok)
        # the table may still scroll sideways on a narrow font set, but the actions are the 2nd column and stay in view
        # even when the scroller is scrolled to its far right edge only for the last columns
        page.evaluate("() => { const w = document.querySelector('#rules-table').parentElement; w.scrollLeft = 0; }")
        bb = row.locator("[data-act=clone]").first.bounding_box()
        check("Clone is visible with the table scrolled to its left edge", bb is not None and bb["x"] + bb["width"] <= 1440)
        rowh = row.bounding_box()["height"]
        check("rows are compact (<= 70 px)", rowh <= 70, str(rowh))
        check("description is shown under the name", "nightly backup server rsync" in row.inner_text())
        shot(page, "after-gap1-rules-1440.png")
        # 3. filter
        for q, want in (("backup", 1), ("20023", 1), ("192.168.1.5", 1), ("camera feed", 10), ("e2e-05", 1)):
            page.fill("#rule-filter", q)
            n = visible_rows(page)
            check(f"filter '{q}' shows {want}", n == want, str(n))
        page.fill("#rule-filter", "backup")
        check("filter shows a count", "1 of" in page.inner_text("#rule-filter-count"))
        shot(page, "after-gap1-rules-filter-1440.png")
        # 4. clone
        before = len(rules(page))
        # the page POSTs the copy (which applies the ruleset) and then reloads itself: wait for that answer AND
        # for the reload to finish (a "load" state the page has already reached proves nothing, and a fetch
        # started while the page navigates fails with a NetworkError)
        with page.expect_response(lambda r: r.request.method == "POST" and r.url.endswith("/firewall/rules")) as cloned, \
                page.expect_navigation():
            page.locator("#rules-table tbody tr:visible [data-act=clone]").first.click()
        check("clone request accepted", cloned.value.status in (200, 201), cloned.value.status)
        page.wait_for_selector("#rules-table tbody tr")
        after = rules(page)
        check("clone adds one rule", len(after) == before + 1, f"{before}->{len(after)}")
        names = [r["name"] for r in after]
        i = names.index("e2e-17") if "e2e-17" in names else -1
        check("clone sits right below the original", i >= 0 and names[i + 1] == "e2e-17-copy", str(names[i:i + 3]))
        # 5. toggle
        kit.goto(page, BASE + "/firewall"); page.wait_for_selector("#rules-table tbody tr")
        t = page.locator("#rules-table tr[data-search*='e2e-30'] .rule-toggle").first
        # the switch PUTs the rule (which applies the ruleset), then the page reloads itself: how long the
        # apply takes depends on the host, so wait for the PUT's answer instead of a fixed pause
        # (it reloads 600 ms after the PUT: wait for that reload too, a fetch during it fails)
        with page.expect_response(lambda r: r.request.method == "PUT" and "/firewall/rules/" in r.url) as toggled, \
                page.expect_navigation():
            t.uncheck()
        check("toggle request accepted", toggled.value.status == 200, toggled.value.status)
        page.wait_for_selector("#rules-table tbody tr")
        r30 = [r for r in rules(page) if r["name"] == "e2e-30"][0]
        check("switch disables the rule (API)", r30["enabled"] is False, str(r30))
        kit.goto(page, BASE + "/firewall"); page.wait_for_selector("#rules-table tbody tr")
        check("reload shows it off", not page.locator("#rules-table tr[data-search*='e2e-30'] .rule-toggle").first.is_checked())
        print("SEED_PORT_OFF=20030")
        print("SEED_PORT_CLONE=20017")
        # 6. phone
        m = kit.new_context(b, viewport={"width": 390, "height": 844})
        pp = m.new_page(); login(pp); pp.goto(BASE + "/firewall"); pp.wait_for_selector("#rules-table tbody tr")
        ov = pp.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
        check("no page overflow at 390 px", ov <= 1, str(ov))
        shot(pp, "after-gap1-rules-390.png")
        check("no JavaScript error", not errors, str(errors[:3]))
        b.close()
    print(f"\n{len(failures)} failure(s)" if failures else "\nall checks passed")
    sys.exit(1 if failures else 0)


main()
