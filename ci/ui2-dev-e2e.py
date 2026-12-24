#!/usr/bin/env python3
"""Browser e2e of lane E (Devices & Traffic) of the redesigned UI on a real install.

Everything is reached by CLICKING from the sign-in page (the only address typed is the site itself):
  1. sign in, click Devices in the rail: every device the router knows has a NAME (lease host name, or "Unknown device xx:xx"),
     the joined list shows address, network, status and measured bytes; filter, chips, network select;
  2. rename a device in place (click the name, type, Enter): the new name survives a reload and shows in the palette;
  3. open a device: the drawer shows its facts and its controls; Esc closes it and gives focus back;
  4. every tab of Devices and Traffic opens by click and draws real data or an honest empty state;
  5. Traffic: history chart (after the collector has run), heaviest devices carry names, live page shows rates after two looks,
     internet quality lists the gateway state or says there is none, settings show byte counting ON (the default);
  6. both themes at 390 / 1366 / 1440 / 1920 wide: no horizontal overflow; keyboard: Tab reaches the main content, `/` focuses
     the device filter, Ctrl K finds a device by name, `?` opens the shortcut sheet, Esc closes dialogs;
  7. honesty: none of the mockup's sample text on any page; no console errors.
Screenshots go to $E2E_SHOTS. Exit 0 = every check passed.
Usage: BASE_URL=https://host:8443 E2E_USER=admin E2E_PASSWORD=... [E2E_SHOTS=dir] ui2-dev-e2e.py [chromium,firefox]
"""
import os
import sys

from playwright.sync_api import sync_playwright

BASE = os.environ.get("BASE_URL", "https://localhost:8443").rstrip("/")
USER = os.environ["E2E_USER"]
PASSWORD = os.environ["E2E_PASSWORD"]
SHOTS = os.environ.get("E2E_SHOTS", "")
BROWSERS = (sys.argv[1] if len(sys.argv) > 1 else "chromium").split(",")
SAMPLE = ["Kids tablet 2", "gateway-1", "1,284", "203.0.113.18", "Fibre (WAN1)", "example-social.test", "Living room TV", "LTE backup", "blocked today"]
WIDTHS = [(390, 844), (1366, 768), (1440, 900), (1920, 1080)]
failures = []


def check(name, ok, detail=""):
    print(("PASS" if ok else "FAIL") + ": " + name + ("" if ok else "  " + str(detail)[:400]), flush=True)
    if not ok:
        failures.append(name)


def shot(page, name):
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        page.screenshot(path=os.path.join(SHOTS, name + ".png"))


def shot3(page, tag, key):
    """one page in dark and light at desktop width and dark on a phone: key-dark/-light/-phone"""
    for t in ("dark", "light"):
        theme(page, t)
        shot(page, tag + key + "-" + t)
    theme(page, "dark")
    page.set_viewport_size({"width": 390, "height": 844})
    if "drawer" not in key and "confirm" not in key and "dialog" not in key:
        page.reload()  # charts measure their box when they draw: a phone loads the page at its own width
        page.wait_for_timeout(2500)
    page.wait_for_timeout(300)
    shot(page, tag + key + "-phone")
    page.set_viewport_size({"width": 1440, "height": 900})
    page.wait_for_timeout(200)


def theme(page, t):
    page.evaluate("t => { localStorage.setItem('pk-theme', t); document.documentElement.dataset.theme = t; }", t)
    page.wait_for_timeout(200)


def overflow(page):
    return page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")


def rail(page, key):
    """Click a rail section (desktop rail, or the phone's More menu is not needed: the rail is a bar on phones too)."""
    page.click('[data-testid="rail-%s"]' % key)
    page.wait_for_load_state("domcontentloaded")


def tab(page, label):
    page.get_by_role("tab", name=label).click()
    page.wait_for_load_state("domcontentloaded")


def ready(page, sel="#dev"):
    page.wait_for_selector(sel + ":not([aria-busy])", timeout=15000)


def parse_bytes(t):
    """'261 MB' -> bytes (decimal or binary units: the comparison allows 6 % either way)"""
    import re
    m = re.match(r"\s*([\d.,]+)\s*([kKMGT]?)B", t)
    if not m:
        return None
    return float(m.group(1).replace(",", "")) * {"": 1, "k": 1e3, "K": 1e3, "M": 1e6, "G": 1e9, "T": 1e12}[m.group(2)]


def near(shown, real, tol=0.06):
    return shown is not None and abs(shown - real) <= max(tol * real, 1024)


def figures(page, out):
    """Every number the Devices and Traffic pages print is compared with what the router's own API says."""
    import json
    api = page.request.get(BASE + "/api/v1/ui/dev/devices").json()
    devs = api["devices"]
    page.goto(BASE + "/devices")
    ready(page)
    sub = page.inner_text("#dev .ph .sub")
    with page.expect_download() as dl:
        page.click('[data-testid="dev-export"]')
    import re as _re
    txt = open(dl.value.path()).read()
    check("Export gives a CSV with one line per device", txt.splitlines()[0].startswith("Name,Address,MAC") and len(txt.strip().splitlines()) == len(devs) + 1, txt[:200])
    page.wait_for_function("[...document.querySelectorAll('#dev [data-testid=dev-row] td.num.hp')].some(td => /b\\/s/.test(td.textContent))", timeout=20000)
    check("the Now column shows a measured rate for a busy device", True)
    n_online = sum(1 for d in devs if d["online"])
    check("figure: header says %d online of %d" % (n_online, len(devs)), ("%d online of %d" % (n_online, len(devs))) in sub, sub)
    out["figures"] += 1
    chips = {c.get_attribute("data-chip"): c.inner_text() for c in page.locator("#dev [data-chip]").all()}
    want = {"all": len(devs), "online": n_online, "offline": sum(1 for d in devs if not d["online"]), "new": sum(1 for d in devs if d["new"]), "fixed": sum(1 for d in devs if d["fixed"])}
    for k, v in want.items():
        got = [t for kk, t in chips.items() if kk and kk.lower().startswith(k)]
        ok = bool(got) and got[0].strip().split()[-1] == str(v)
        check("figure: chip %s shows %d" % (k, v), ok, chips)
        out["figures"] += 1
        if not ok:
            out["wrong"] += 1
    for d in devs:
        if d["up_24h"] is None:
            continue
        row = page.locator('#dev [data-testid="dev-row"]', has_text=d["mac"]).first
        t = row.inner_text()
        real = d["up_24h"] + d["down_24h"]
        shown = parse_bytes(t.split("\n")[-2]) if False else None
        import re
        vals = [parse_bytes(x) for x in re.findall(r"[\d.,]+\s*[kKMGT]?B", t)]
        ok = any(near(v, real) for v in vals if v)
        check("figure: %s last 24 h = %s" % (d["name"], real), ok, (t, real))
        out["figures"] += 1
        if not ok:
            out["wrong"] += 1
    page.goto(BASE + "/traffic")
    ready(page, "#trf")
    page.wait_for_timeout(1500)
    rows = page.request.get(BASE + "/api/insights/devices?window=24h&limit=50").json()["rows"]
    total = sum(r["bytes"] for r in rows)
    body = page.inner_text("#trf")
    for r in rows[:3]:
        name = ([d["name"] for d in devs if r["ip"] in d["ips"]] or [r["device"]])[0]
        line = [l for l in body.split("\n") if l.strip().startswith(name)]
        vals = [parse_bytes(x) for x in __import__("re").findall(r"[\d.,]+\s*[kKMGT]?B", " ".join(body.split("\n")[body.split("\n").index(line[0]):][:3]))] if line else []
        ok = bool(line) and any(near(v, r["bytes"]) for v in vals if v)
        check("figure: Traffic lists %s with %d bytes" % (name, r["bytes"]), ok, line)
        out["figures"] += 1
        if not ok:
            out["wrong"] += 1


def seg_flows(page, tag):
    """Switch isolation on, adopt a new device, give a device a time limit and a DNS policy, pause it, keep its address: all by clicking."""
    page.goto(BASE + "/devices")
    ready(page)
    page.click('[data-testid="tab-groups"], a:has-text("Groups & isolation")')
    page.wait_for_selector('[data-testid="segment"]')
    page.click('[data-testid="segment"] [data-seg-toggle]')
    page.wait_for_selector('[data-testid="confirm"]')
    shot3(page, tag, "groups-confirm")
    page.click("[data-testid=confirm] [data-yes]")
    page.wait_for_function("document.querySelector('[data-testid=segment] [data-seg-toggle]').getAttribute('aria-checked')==='true'", timeout=20000)
    check("isolation switches on for the LAN network", True)
    page.wait_for_timeout(1500)
    page.reload()
    page.wait_for_selector('[data-testid="group-row"]')
    check("devices were adopted into the home group", "home" in page.inner_text('[data-testid="groups-card"]'))
    shot3(page, tag, "groups-on")
    # time limit policy
    page.click('a:has-text("Time limits")')
    page.wait_for_selector('[data-testid="new-policy"]')
    page.click('[data-testid="new-policy"]')
    page.wait_for_selector('[data-testid="policy-dialog"]')
    shot3(page, tag, "time-policy-dialog")
    page.keyboard.press("Escape")
    # drawer: time limit and DNS policy on the tablet
    page.goto(BASE + "/devices")
    ready(page)
    page.fill('[data-testid="dev-filter"]', "pixel")
    page.click('[data-testid="dev-open"]')
    page.wait_for_selector('#dvgroup', timeout=15000)
    check("drawer of a grouped device shows group, time limit and DNS policy", page.locator('#dvtime').count() == 1 and page.locator('#dvdns').count() == 1)
    page.select_option('#dvdns', label="strict")
    page.wait_for_timeout(2500)
    page.reload()
    ready(page)
    page.fill('[data-testid="dev-filter"]', "pixel")
    page.click('[data-testid="dev-open"]')
    page.wait_for_selector('#dvdns', timeout=15000)
    check("the DNS policy of the device was saved", page.eval_on_selector('#dvdns', "e => e.selectedOptions[0].textContent") == "strict")
    shot3(page, tag, "device-drawer-grouped")
    page.keyboard.press("Escape")


def run(pw, name):
    b = getattr(pw, name).launch()
    ctx = b.new_context(ignore_https_errors=True, viewport={"width": 1440, "height": 900})
    page = ctx.new_page()
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" and "favicon" not in m.text and "401" not in m.text and "Failed to load resource" not in m.text else None)
    tag = name + "-"

    # ---- 1. sign in and open Devices by click -----------------------------------------------------------------
    page.goto(BASE + "/?ui=2")
    page.fill("#u", USER)
    page.fill("#p", PASSWORD)
    page.click("#go")
    page.wait_for_selector('[data-testid="overview"]', timeout=15000)
    rail(page, "devices")
    ready(page)
    check("Devices opens from the rail", page.url.endswith("/devices"), page.url)
    rows = page.locator('[data-testid="dev-row"]')
    check("the list has the devices of the network", rows.count() >= 4, rows.count())
    names = [n.strip() for n in page.locator('[data-testid="dev-name"]').all_inner_texts()]
    check("a device is named by what it calls itself (lease host name)", "pixel-tablet" in names and "ron-laptop" in names, names)
    check("a device nobody named gets a readable placeholder, not a bare address", any(n.startswith("Unknown device ") for n in names), names)
    txt = page.inner_text("#dev")
    check("addresses and MACs are shown beside the names", "192.168.50.20" in txt and "02:11:22:33:7c:2e" in txt)
    check("no row is named by its IP address alone", not any(n.startswith("192.168.") for n in names), names)
    shot3(page, tag, "devices")

    # filter, chips
    page.fill('[data-testid="dev-filter"]', "laptop")
    check("filter narrows the list by name", page.locator('[data-testid="dev-row"]').count() == 1)
    page.fill('[data-testid="dev-filter"]', "")
    page.click('#dev [data-chip="new"]')
    check("the New chip lists unnamed devices only", page.locator('[data-testid="dev-row"]').count() >= 1 and all(n.startswith("Unknown device") for n in [x.strip() for x in page.locator('[data-testid="dev-name"]').all_inner_texts()]))
    page.click('#dev [data-chip="all"]')

    # ---- 2. rename in place --------------------------------------------------------------------------------------
    unk = page.locator('[data-testid="dev-row"]', has_text="Unknown device").first
    mac = unk.get_attribute("data-mac")
    unk.locator('[data-testid="dev-name"]').click()
    page.fill('[data-testid="rename-input"]', "Garage TV")
    page.keyboard.press("Enter")
    page.wait_for_selector('[data-testid="dev-name"]:text-is("Garage TV")', timeout=8000)
    check("rename in place shows the new name", True)
    page.reload()
    ready(page)
    check("the new name survives a reload", page.locator('[data-testid="dev-row"][data-mac="%s"] [data-testid="dev-name"]' % mac).inner_text().strip() == "Garage TV")
    page.locator('[data-testid="dev-row"][data-mac="%s"] [data-testid="dev-name"]' % mac).click()
    page.fill('[data-testid="rename-input"]', "should not stick")
    page.keyboard.press("Escape")
    check("Esc leaves the name alone", page.locator('[data-testid="dev-row"][data-mac="%s"] [data-testid="dev-name"]' % mac).inner_text().strip() == "Garage TV")
    page.keyboard.press("Control+k")
    page.fill("#pk-palq", "Garage")
    page.wait_for_timeout(500)
    check("Ctrl K finds the device by its new name", "Garage TV" in page.inner_text("body"))
    page.keyboard.press("Escape")

    # ---- 3. the drawer ---------------------------------------------------------------------------------------------
    page.locator('[data-testid="dev-row"]', has_text="ron-laptop").locator('[data-testid="dev-open"]').click()
    page.wait_for_selector('[data-testid="dev-drawer"] dl.kv')
    d = page.inner_text('[data-testid="dev-drawer"]')
    check("the drawer shows address, MAC and where the name came from", "192.168.50.21" in d and "02:11:22:33:44:01" in d and "Name from" in d, d)
    shot3(page, tag, "device-drawer")
    page.keyboard.press("Escape")
    check("Esc closes the drawer", page.locator('[data-testid="dev-drawer"]').count() == 0)

    # ---- 4. every tab by click ---------------------------------------------------------------------------------
    for label, sel, key in [("Groups & isolation", "#grp", "groups"), ("Time limits", "#tim", "time"), ("DNS policy", "#dns", "dns")]:
        tab(page, label)
        ready(page, sel)
        body = page.inner_text(sel)
        check(label + " opens by click and draws", len(body) > 60 and "Could not load" not in body, body[:200])
        shot3(page, tag, key)
    page.click('[data-testid="rail-devices"]')
    tab(page, "All devices")
    ready(page)

    # ---- 5. Traffic ----------------------------------------------------------------------------------------------
    rail(page, "traffic")
    ready(page, "#trf")
    page.wait_for_timeout(1500)
    body = page.inner_text("#trf")
    check("Traffic opens from the rail", page.url.endswith("/traffic"))
    check("Traffic says what it is: a measured history, or why there is none", "Bandwidth" in body or "No traffic recorded" in body, body[:300])
    shot3(page, tag, "traffic")
    tab(page, "Live now")
    ready(page, "#live")
    page.wait_for_timeout(9000)
    body = page.inner_text("#live")
    check("Live shows port rates and device rates after two looks", "Ports" in body and ("Devices right now" in body), body[:300])
    check("live device rates are named", "ron-laptop" in body or "pixel-tablet" in body or "Nothing is moving" in body, body[:600])
    shot3(page, tag, "live")
    tab(page, "Internet quality")
    ready(page, "#upl")
    page.wait_for_timeout(800)
    check("Internet quality draws or says there is no uplink", len(page.inner_text("#upl")) > 60)
    shot3(page, tag, "internet")
    tab(page, "Settings")
    ready(page, "#tset")
    check("byte counting is ON by default", "Byte counting is on" in page.inner_text("#tset"), page.inner_text("#tset")[:300])
    shot3(page, tag, "traffic-settings")

    # ---- 6. themes, widths, keyboard ---------------------------------------------------------------------------
    for path_label, sel in [("Devices", "#dev"), ("Traffic", "#trf")]:
        page.goto(BASE + ("/devices" if path_label == "Devices" else "/traffic"))
        ready(page, sel)
        for t in ("dark", "light"):
            theme(page, t)
            for w, h in WIDTHS:
                page.set_viewport_size({"width": w, "height": h})
                page.wait_for_timeout(250)
                check("%s %s at %d: no horizontal overflow" % (path_label, t, w), overflow(page) <= 1, overflow(page))
            page.set_viewport_size({"width": 1440, "height": 900})
    page.goto(BASE + "/devices")
    ready(page)
    for t in ("dark", "light"):
        theme(page, t)
    page.set_viewport_size({"width": 390, "height": 844})
    theme(page, "dark")
    page.set_viewport_size({"width": 1440, "height": 900})
    theme(page, "dark")
    page.keyboard.press("/")
    check("/ focuses the device filter", page.evaluate("document.activeElement && document.activeElement.dataset.testid") == "dev-filter")
    page.keyboard.press("Escape")
    page.evaluate("document.activeElement && document.activeElement.blur()")
    page.keyboard.press("?")
    page.wait_for_selector('[data-testid="shortcuts"]')
    check("? opens the shortcut sheet and it lists the Devices and Traffic shortcuts", "Devices" in page.inner_text('[data-testid="shortcuts"]'))
    page.keyboard.press("Escape")
    # Tab order reaches the page content
    page.keyboard.press("Tab")
    seen = set()
    for _ in range(40):
        seen.add(page.evaluate("(document.activeElement.dataset||{}).testid||document.activeElement.id||document.activeElement.tagName"))
        page.keyboard.press("Tab")
    check("Tab reaches the device filter and the rows", "dev-filter" in seen or "dvq" in seen, seen)

    # ---- 7. honesty and errors --------------------------------------------------------------------------------
    for p in ["/devices", "/devices/groups", "/devices/time", "/devices/dns", "/traffic", "/traffic/live", "/traffic/internet", "/traffic/settings"]:
        page.goto(BASE + p)
        page.wait_for_timeout(1200)
        t = page.inner_text("body")
        bad = [s for s in SAMPLE if s in t]
        check("no sample text on " + p, not bad, bad)
    # the old addresses lead to the new pages
    page.goto(BASE + "/insights")
    check("/insights leads to Traffic with the switch on", page.url.endswith("/traffic"), page.url)
    page.goto(BASE + "/segmentation?ui=1")
    check("?ui=1 still serves the old segmentation page", "/ui2/a/" not in page.content())
    # ---- 8. segmentation flows (needs a LAN port with devices on it: E2E_SEG=1) ---------------------------------
    if os.environ.get("E2E_SEG"):
        seg_flows(page, tag)
    # ---- 9. figures and jobs --------------------------------------------------------------------------------
    out = {"figures": 0, "wrong": 0}
    figures(page, out)
    if SHOTS:
        import json
        json.dump(out, open(os.path.join(SHOTS, "figures.json"), "w"))
    check("no console errors on any page", not errors, errors[:5])
    b.close()


with sync_playwright() as pw:
    for n in BROWSERS:
        print("== " + n, flush=True)
        run(pw, n)
if failures:
    print("\n%d FAILED:\n  %s" % (len(failures), "\n  ".join(failures)))
    sys.exit(1)
print("\nall checks passed")
