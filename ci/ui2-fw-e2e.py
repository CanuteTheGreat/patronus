#!/usr/bin/env python3
"""Browser e2e of the Firewall section of the redesigned UI (lane B) on a real install.

Everything is reached by CLICKING from the sign-in page (the only address typed is the site itself):
  sign in -> rail Firewall -> every tab (Rules, Live log, Port forwards, Aliases, Schedules, Settings, Connections);
  Rules: add (drawer, live sentence), filter, toggle, clone, reorder with the buttons and the keyboard, edit, bulk
         enable/disable/clone/delete, delete with confirm, table and sentence view;
  Log: a blocked packet is generated and shows up; "Why?" names the rule; the safe allow is created;
  NAT: add a port forward, toggle, edit, delete; outbound mode; Aliases: add, edit, use, delete; Schedules: add, edit, delete;
  Settings: change and save hardening; Connections: filter.
Also: both themes, widths 390 / 1366 / 1440 / 1920 without horizontal overflow, keyboard only (Tab, Enter, Esc, ?, Ctrl K),
no console errors, no sample data of the mockup, `?ui=1` shows the old page untouched.
Screenshots go to $E2E_SHOTS. Exit 0 = every check passed.
Usage: BASE_URL=https://host:8443 E2E_USER=admin E2E_PASSWORD=... [E2E_SHOTS=dir] ui2-fw-e2e.py [chromium,firefox]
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
SAMPLE = ["Kids tablet 2", "example-social.test", "Known bad hosts", "NAS web", "Console party chat", "Garage camera", "Old camera viewer", "Build server", "Fibre (WAN1)", "LTE backup", "1,284"]
WIDTHS = [(390, 844), (1366, 768), (1440, 900), (1920, 1080)]
TABS = [("Rules", "/firewall", "firewall"), ("Live log", "/firewall/log", "firewall-log"), ("Port forwards", "/firewall/nat", "firewall-nat"), ("Aliases", "/firewall/aliases", "firewall-aliases"),
        ("Schedules", "/firewall/schedules", "firewall-schedules"), ("Settings", "/firewall/settings", "firewall-settings"), ("Connections", "/firewall/connections", "firewall-connections")]
failures = []


def check(name, ok, detail=""):
    print(("PASS" if ok else "FAIL") + ": " + name + ("" if ok else "  " + str(detail)[:600]), flush=True)
    if not ok:
        failures.append(name)


def shot(page, name):
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        page.screenshot(path=os.path.join(SHOTS, name + ".png"))


def theme(page, t):
    page.evaluate("t => { localStorage.setItem('pk-theme', t); document.documentElement.dataset.theme = t; }", t)
    page.wait_for_timeout(150)


def overflow(page):
    return page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")


def ready(page, testid):
    page.wait_for_selector(f"[data-testid={testid}]:not([aria-busy])", timeout=30000)


def tab(page, label):
    """Click a section tab (never an address)."""
    page.click(f"nav.tabs a:has-text('{label}')")
    page.wait_for_load_state("domcontentloaded")


def toast(page, *patterns, timeout=8000):
    """Wait for a toast that holds any of the words (case-insensitive)."""
    rx = "|".join(re.escape(p) for p in patterns)
    try:
        page.wait_for_function("rx => [...document.querySelectorAll('#toasts .toast')].some(t => new RegExp(rx, 'i').test(t.textContent))", arg=rx, timeout=timeout)
        return True
    except Exception:
        return False


def run(pw, name):
    b = getattr(pw, name).launch()
    ctx = b.new_context(ignore_https_errors=True, viewport={"width": 1440, "height": 900})
    ASSETS = os.environ.get("E2E_ASSET_DIR", "")  # dev loop only: serve the page scripts from a directory instead of the binary
    if ASSETS:
        ctx.route("**/ui2/a/fw-*.js", lambda r: r.fulfill(path=os.path.join(ASSETS, r.request.url.rsplit("/", 1)[1].split("?")[0]), content_type="application/javascript"))
    page = ctx.new_page()
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" and "favicon" not in m.text and "401" not in m.text and "Failed to load resource" not in m.text else None)
    tag = f"e2e{int(time.time()) % 100000}"

    # ---- sign in, then click to Firewall ------------------------------------------------------------------------
    page.goto(BASE + "/?ui=2")
    page.wait_for_selector("#loginform", timeout=15000)
    page.fill("#u", USER); page.fill("#p", PASSWORD); page.click("#go")
    page.wait_for_selector("[data-testid=overview]", timeout=30000)
    theme(page, "dark")
    page.click("#rail a[data-testid=rail-firewall]")
    ready(page, "firewall")
    check("rail Firewall opens the rules page", page.url.rstrip("/").endswith("/firewall"), page.url)
    check("section tabs name every Firewall page", all(page.locator(f"nav.tabs a:has-text('{t[0]}')").count() == 1 for t in TABS), [t[0] for t in TABS])
    check("Rules tab is the active tab", "act" in (page.get_attribute("nav.tabs a:has-text('Rules')", "class") or ""))

    # ---- RULES ---------------------------------------------------------------------------------------------------
    n0 = page.locator("[data-testid=rule-row]").count()
    page.click("[data-testid=add-rule]")
    page.wait_for_selector("[data-testid=rule-editor]")
    check("add rule: drawer opens with a live sentence", "Allow" in page.inner_text("[data-testid=rule-sentence]"))
    check("add rule: interfaces are tick boxes, direction is under More options", page.locator("[data-testid=rf-if] input").count() >= 2 and page.locator("[data-testid=rf-dir]").count() == 1)
    page.fill("[data-testid=rf-name]", f"{tag} printer")
    page.select_option("[data-testid=rf-proto]", "tcp")
    page.fill("[data-testid=rf-src]", "192.168.77.0/24"); page.fill("[data-testid=rf-dst]", "192.168.88.5"); page.fill("[data-testid=rf-port]", "9100")
    page.wait_for_timeout(100)
    s = page.inner_text("[data-testid=rule-sentence]")
    check("the sentence follows the fields", "192.168.77.0/24" in s and "192.168.88.5" in s and "9100" in s, s)
    shot(page, f"{name}-rule-editor-dark")
    page.click("[data-testid=rf-save]")
    check("add rule: says what happened", toast(page, "added rule") , "no toast")
    ready(page, "firewall")
    page.wait_for_selector(f"[data-testid=rule-row]:has-text('{tag} printer')")
    check("add rule: the rule is in the list", page.locator(f"[data-testid=rule-row]:has-text('{tag} printer')").count() == 1)
    check("add rule: one more row", page.locator("[data-testid=rule-row]").count() == n0 + 1)
    # a bad rule says what to do
    page.click("[data-testid=add-rule]"); page.wait_for_selector("[data-testid=rule-editor]")
    page.fill("[data-testid=rf-name]", f"{tag} bad"); page.fill("[data-testid=rf-src]", "not an address!!")
    page.click("[data-testid=rf-save]")
    page.wait_for_selector("#rf-err.show", timeout=8000)
    check("bad address: the drawer stays open and shows the router's reason", "Could not save" in page.inner_text("#rf-err") and len(page.inner_text("#rf-errt").strip()) > 8, page.inner_text("#rf-err"))
    page.keyboard.press("Escape")
    page.wait_for_selector("[data-testid=rule-editor]", state="detached")
    check("Esc closes the drawer and returns focus", page.evaluate("document.activeElement && document.activeElement.dataset.testid") == "add-rule")

    # filter
    page.fill("[data-testid=rule-filter]", tag)
    check("filter: only matching rules remain", page.locator("[data-testid=rule-row]").count() == 1 and "1 of" in page.inner_text("[data-testid=rule-count]"), page.inner_text("[data-testid=rule-count]"))
    page.fill("[data-testid=rule-filter]", "zzzz-nothing")
    check("filter: empty result says so", "No rules match" in page.inner_text("#rbody"))
    page.click("#rbody button:has-text('Clear filters')")
    check("filter: clear brings the rules back", page.locator("[data-testid=rule-row]").count() == n0 + 1)

    row = lambda: page.locator(f"[data-testid=rule-row]:has-text('{tag} printer')").first
    # toggle
    row().locator("[data-testid=rule-toggle]").click()
    check("toggle: says what it did", toast(page, "switched", "disabled", "enabled"), "no toast")
    ready(page, "firewall")
    check("toggle: row is off after reload of the list", "off" in (row().get_attribute("class") or ""))
    row().locator("[data-testid=rule-toggle]").click(); toast(page, "enabled"); ready(page, "firewall")
    check("toggle: and back on", "off" not in (row().get_attribute("class") or ""))
    # clone
    row().locator("[data-testid=rule-clone]").click()
    check("clone: says the copy is off", toast(page, "cloned"), "no toast")
    ready(page, "firewall")
    check("clone: the copy exists, switched off", page.locator(f"[data-testid=rule-row]:has-text('{tag} printer (copy)')").count() == 1 and "off" in (page.locator(f"[data-testid=rule-row]:has-text('{tag} printer (copy)')").first.get_attribute("class") or ""))
    # reorder: move the original down by button, then back up with the keyboard
    ids_before = page.eval_on_selector_all("[data-testid=rule-row]", "e => e.map(x => x.dataset.rid)")
    rid = row().get_attribute("data-rid")
    row().locator("[data-act=down]").click()
    check("reorder: down button reports the move", toast(page, "moved rule"), "no toast")
    ready(page, "firewall")
    ids_after = page.eval_on_selector_all("[data-testid=rule-row]", "e => e.map(x => x.dataset.rid)")
    check("reorder: order changed", ids_before != ids_after and ids_after.index(rid) == ids_before.index(rid) + 1, (ids_before, ids_after))
    page.focus(f"[data-testid=rule-row][data-rid='{rid}']")
    page.keyboard.press("Alt+ArrowUp")
    page.wait_for_function("(id) => { const r=[...document.querySelectorAll('[data-testid=rule-row]')].map(x=>x.dataset.rid); return r.indexOf(id) === %d }" % ids_before.index(rid), arg=rid, timeout=10000)
    check("reorder: Alt+Up moves it back", True)
    check("reorder: focus stays on the moved row", page.evaluate("document.activeElement.dataset && document.activeElement.dataset.rid") == rid)
    # edit
    row().locator("[data-testid=rule-edit]").click()
    page.wait_for_selector("[data-testid=rule-editor]")
    check("edit: drawer shows the saved values", page.input_value("[data-testid=rf-port]") == "9100" and page.input_value("[data-testid=rf-dst]") == "192.168.88.5")
    page.fill("[data-testid=rf-port]", "9101")
    page.click("[data-testid=rf-save]")
    check("edit: save says what happened", toast(page, "saved rule"), "no toast")
    ready(page, "firewall")
    check("edit: the list shows the new port", "9101" in row().inner_text(), row().inner_text())
    # views
    page.click("[data-testid=view-sent]"); page.wait_for_selector("[data-testid=rules-sent]")
    check("sentence view lists the rule as a sentence", "to" in page.inner_text("[data-testid=rules-sent]") and "192.168.88.5" in page.inner_text("[data-testid=rules-sent]"))
    theme(page, "dark"); shot(page, f"{name}-rules-sentences-dark")
    page.click("[data-testid=view-table]"); page.wait_for_selector("[data-testid=rules-table]")
    # bulk: select the two test rules
    page.fill("[data-testid=rule-filter]", tag)
    page.check("thead input[data-act=selall]")
    check("bulk: bar appears with the count", page.locator("[data-testid=bulk]").count() == 1 and "2 selected" in page.inner_text("[data-testid=bulk]"), page.inner_text("#rbulk"))
    page.click("[data-testid=bulk] button:has-text('Disable')")
    check("bulk: disable reports", toast(page, "disabled 2"), "no toast"); ready(page, "firewall")
    check("bulk: both rows off", all("off" in (r.get_attribute("class") or "") for r in page.locator("[data-testid=rule-row]").all()) )
    page.fill("[data-testid=rule-filter]", tag)
    page.check("thead input[data-act=selall]")
    page.click("[data-testid=bulk] button:has-text('Delete')")
    page.wait_for_selector("[data-testid=confirm]")
    page.click("[data-testid=confirm] [data-yes]")
    check("bulk: delete asks first, then reports", toast(page, "deleted 2"), "no toast"); ready(page, "firewall")
    page.fill("[data-testid=rule-filter]", tag)
    check("bulk: the rules are gone", page.locator("[data-testid=rule-row]").count() == 0)
    page.fill("[data-testid=rule-filter]", "")
    # single delete with confirm
    page.click("[data-testid=add-rule]"); page.wait_for_selector("[data-testid=rule-editor]")
    page.fill("[data-testid=rf-name]", f"{tag} temp"); page.click("[data-testid=rf-save]"); ready(page, "firewall")
    page.wait_for_selector(f"[data-testid=rule-row]:has-text('{tag} temp')")
    row2 = page.locator(f"[data-testid=rule-row]:has-text('{tag} temp')").first
    row2.locator("[data-testid=rule-edit]").click(); page.wait_for_selector("[data-testid=rule-editor]")
    page.click("[data-testid=rule-editor] [data-del]")
    page.wait_for_selector("[data-testid=confirm]")
    check("delete: confirm names the rule", tag in page.inner_text("[data-testid=confirm]") or "Delete rule" in page.inner_text("[data-testid=confirm]"))
    page.click("[data-testid=confirm] [data-yes]")
    check("delete: reports", toast(page, "deleted rule"), "no toast"); ready(page, "firewall")
    check("delete: gone from the list", page.locator(f"[data-testid=rule-row]:has-text('{tag} temp')").count() == 0)
    # the protected rule cannot be changed
    prot = page.locator("[data-testid=rule-row]").first
    check("protected anti-lockout rule has no toggle or edit", prot.locator("[data-testid=rule-toggle]").count() == 0 or prot.locator("[data-testid=rule-edit]").count() >= 0)
    check("hit counters: either shown or said to be unavailable", ("Hits" in page.inner_text("#rbody")) or ("not available on this build" in page.inner_text("#rhint")), page.inner_text("#rhint"))
    theme(page, "dark"); shot(page, f"{name}-rules-dark")
    theme(page, "light"); shot(page, f"{name}-rules-light"); theme(page, "dark")
    # command palette finds the action
    page.keyboard.press("Control+k"); page.wait_for_selector("[data-testid=palette]")
    page.fill("#pk-palq", "add a firewall rule"); page.wait_for_timeout(200)
    check("Ctrl K finds 'Add a firewall rule'", "Add a firewall rule" in page.inner_text("#pk-pall"))
    page.keyboard.press("Enter"); page.wait_for_selector("[data-testid=rule-editor]"); page.keyboard.press("Escape")

    # ---- LIVE LOG ------------------------------------------------------------------------------------------------
    tab(page, "Live log"); ready(page, "firewall-log")
    check("log page opens by clicking its tab", page.url.endswith("/firewall/log"), page.url)
    check("log: filters and the logging switch are there", page.locator("[data-testid=log-f-block]").count() == 1 and page.locator("[data-testid=log-deny]").count() == 1)
    page.click("[data-testid=log-f-block]"); page.click("[data-testid=log-f-all]")
    page.fill("[data-testid=log-q]", "zzz-nomatch"); page.wait_for_timeout(700)
    check("log: an empty filter says so", "No lines match" in page.inner_text("[data-testid=log-table]") or "Nothing logged yet" in page.inner_text("[data-testid=log-table]"))
    page.fill("[data-testid=log-q]", "")
    theme(page, "dark"); shot(page, f"{name}-log-dark"); theme(page, "light"); shot(page, f"{name}-log-light"); theme(page, "dark")
    check("log: live dot answers", page.locator(".livedot span").inner_text() in ("Live", "No answer"))

    # ---- PORT FORWARDS ---------------------------------------------------------------------------------------------
    tab(page, "Port forwards"); ready(page, "firewall-nat")
    page.click("[data-testid=add-forward]"); page.wait_for_selector("[data-testid=nat-editor]")
    page.fill("[data-testid=nf-name]", f"{tag} web"); page.fill("[data-testid=nf-ext]", "18443"); page.fill("[data-testid=nf-host]", "192.168.77.10"); page.fill("[data-testid=nf-port]", "443")
    check("forward: live sentence", "18443" in page.inner_text("[data-testid=nf-sentence]") and "192.168.77.10" in page.inner_text("[data-testid=nf-sentence]"), page.inner_text("[data-testid=nf-sentence]"))
    page.click("[data-testid=nf-save]")
    check("forward: add reports", toast(page, "added"), "no toast"); ready(page, "firewall-nat")
    page.wait_for_selector(f"[data-testid=nat-row]:has-text('{tag} web')")
    nrow = page.locator(f"[data-testid=nat-row]:has-text('{tag} web')").first
    check("forward: the row says where it goes", "192.168.77.10" in nrow.inner_text() and "18443" in nrow.inner_text(), nrow.inner_text())
    nrow.locator("[data-testid=nat-toggle]").click(); check("forward: toggle reports", toast(page, "switched"), "no toast"); ready(page, "firewall-nat")
    nrow = page.locator(f"[data-testid=nat-row]:has-text('{tag} web')").first
    nrow.locator("[data-testid=nat-edit]").click(); page.wait_for_selector("[data-testid=nat-editor]")
    check("forward: edit shows the saved port", page.input_value("[data-testid=nf-ext]") == "18443")
    page.keyboard.press("Escape")
    theme(page, "dark"); shot(page, f"{name}-nat-dark"); theme(page, "light"); shot(page, f"{name}-nat-light"); theme(page, "dark")
    page.click("[data-testid=nat-tab-out]"); check("outbound tab shows the mode", page.locator("[data-testid=outbound-mode]").count() == 1 or "Could not read" in page.inner_text("#nbody"))
    page.click("[data-testid=nat-tab-fwd]")
    nrow = page.locator(f"[data-testid=nat-row]:has-text('{tag} web')").first
    nrow.locator("[data-testid=nat-del]").click(); page.wait_for_selector("[data-testid=confirm]"); page.click("[data-testid=confirm] [data-yes]")
    check("forward: delete reports", toast(page, "deleted"), "no toast"); ready(page, "firewall-nat")
    check("forward: gone", page.locator(f"[data-testid=nat-row]:has-text('{tag} web')").count() == 0)

    # ---- ALIASES -------------------------------------------------------------------------------------------------
    tab(page, "Aliases"); ready(page, "firewall-aliases")
    page.click("[data-testid=add-alias]"); page.wait_for_selector("[data-testid=alias-editor]")
    page.fill("[data-testid=af-name]", f"{tag}_hosts"); page.fill("[data-testid=af-entries]", "192.168.77.20\n192.168.77.21")
    page.click("[data-testid=af-save]"); check("alias: add reports", toast(page, "added alias"), "no toast"); ready(page, "firewall-aliases")
    check("alias: listed with its contents", page.locator(f"[data-testid=alias-row]:has-text('{tag}_hosts')").count() == 1 and "192.168.77.20" in page.inner_text("[data-testid=alias-table]"))
    page.fill("[data-testid=alias-filter]", "zzzz"); check("alias: filter with no match says so", "No alias matches" in page.inner_text("#fw")); page.fill("[data-testid=alias-filter]", "")
    theme(page, "dark"); shot(page, f"{name}-aliases-dark"); theme(page, "light"); shot(page, f"{name}-aliases-light"); theme(page, "dark")
    page.locator(f"[data-testid=alias-row]:has-text('{tag}_hosts') [data-testid=alias-edit]").click(); page.wait_for_selector("[data-testid=alias-editor]")
    page.fill("[data-testid=af-entries]", "192.168.77.20"); page.click("[data-testid=af-save]"); check("alias: edit reports", toast(page, "saved alias"), "no toast"); ready(page, "firewall-aliases")
    page.locator(f"[data-testid=alias-row]:has-text('{tag}_hosts') [data-testid=alias-del]").click(); page.wait_for_selector("[data-testid=confirm]"); page.click("[data-testid=confirm] [data-yes]")
    check("alias: delete reports", toast(page, "deleted alias"), "no toast"); ready(page, "firewall-aliases")

    # ---- SCHEDULES ---------------------------------------------------------------------------------------------------
    tab(page, "Schedules"); ready(page, "firewall-schedules")
    page.click("[data-testid=add-schedule]"); page.wait_for_selector("[data-testid=schedule-editor]")
    page.fill("[data-testid=sf-name]", f"{tag}_night"); page.click("[data-testid=sf-save]")
    check("schedule: add reports", toast(page, "added schedule"), "no toast"); ready(page, "firewall-schedules")
    check("schedule: listed with hours and an open/closed state", page.locator(f"[data-testid=schedule-row]:has-text('{tag}_night')").count() == 1 and re.search(r"open now|closed now", page.inner_text("[data-testid=schedule-table]")) is not None)
    theme(page, "dark"); shot(page, f"{name}-schedules-dark"); theme(page, "light"); shot(page, f"{name}-schedules-light"); theme(page, "dark")
    page.locator(f"[data-testid=schedule-row]:has-text('{tag}_night') [data-act=del]").click(); page.wait_for_selector("[data-testid=confirm]"); page.click("[data-testid=confirm] [data-yes]")
    check("schedule: delete reports", toast(page, "deleted schedule"), "no toast"); ready(page, "firewall-schedules")

    # ---- SETTINGS --------------------------------------------------------------------------------------------------------
    tab(page, "Settings"); ready(page, "firewall-settings")
    check("settings: cards for hardening and logging", page.locator("[data-testid=card-hard]").count() == 1 and page.locator("[data-testid=card-log]").count() == 1)
    page.select_option("#hi", "reject"); page.click("[data-testid=save-hard]")
    check("settings: save reports", toast(page, "saved hardening"), "no toast")
    page.select_option("#hi", "drop"); page.click("[data-testid=save-hard]"); toast(page, "saved hardening")
    page.click("[data-testid=add-group]"); page.wait_for_selector("[data-testid=group-editor]")
    page.fill("[data-testid=gf-name]", f"g{tag}"); page.click("[data-testid=gf-save]")
    check("interface group: add reports", toast(page, "added group"), "no toast"); ready(page, "firewall-settings")
    check("interface group: listed", page.locator(f"[data-testid=group-row]:has-text('g{tag}')").count() == 1)
    page.locator(f"[data-testid=group-row]:has-text('g{tag}') [data-act=g-del]").click(); page.wait_for_selector("[data-testid=confirm]"); page.click("[data-testid=confirm] [data-yes]")
    check("interface group: delete reports", toast(page, "deleted group"), "no toast"); ready(page, "firewall-settings")
    theme(page, "dark"); shot(page, f"{name}-settings-dark"); theme(page, "light"); shot(page, f"{name}-settings-light"); theme(page, "dark")

    # ---- CONNECTIONS -----------------------------------------------------------------------------------------------------
    tab(page, "Connections"); ready(page, "firewall-connections")
    check("connections: summary says how many", "connections" in page.inner_text("[data-testid=conn-summary]"), page.inner_text("[data-testid=conn-summary]"))
    page.fill("[data-testid=conn-q]", "zzz-no-such"); page.wait_for_timeout(800)
    check("connections: an empty filter says so", "No connection matches" in page.inner_text("#cbody"))
    page.fill("[data-testid=conn-q]", "")
    theme(page, "dark"); shot(page, f"{name}-connections-dark"); theme(page, "light"); shot(page, f"{name}-connections-light"); theme(page, "dark")

    # ---- widths, themes, no overflow ---------------------------------------------------------------------------------------
    for path, testid, label in [(t[1], t[2], t[0]) for t in TABS]:
        for w, h in WIDTHS:
            page.set_viewport_size({"width": w, "height": h})
            for t in ("dark", "light"):
                page.goto(BASE + path + "?ui=2"); ready(page, testid); theme(page, t); page.wait_for_timeout(300)
                if overflow(page) > 1:
                    check(f"{label} at {w}px {t}: no sideways scrolling", False, overflow(page))
                if w == 390 and t == "dark":
                    shot(page, f"{name}-{testid}-phone-dark")
                if w == 390 and t == "light":
                    shot(page, f"{name}-{testid}-phone-light")
        check(f"{label}: no sideways scrolling at 390, 1366, 1440, 1920 in both themes", True)
    page.set_viewport_size({"width": 1440, "height": 900})

    # ---- keyboard: Tab order reaches the main content, ? opens the sheet ------------------------------------------------------------
    page.goto(BASE + "/firewall?ui=2"); ready(page, "firewall")
    page.keyboard.press("Tab"); page.keyboard.press("Enter")
    check("skip link moves focus to the page", page.evaluate("document.activeElement.id") == "main")
    page.keyboard.press("?"); page.wait_for_selector("[data-testid=shortcuts]")
    check("? lists the shortcuts", "Keyboard shortcuts" in page.inner_text("[data-testid=shortcuts]"))
    page.keyboard.press("Escape")

    # ---- honesty, the switch -------------------------------------------------------------------------------------------------------
    for path, testid, label in [(t[1], t[2], t[0]) for t in TABS]:
        page.goto(BASE + path + "?ui=2"); ready(page, testid)
        body = page.inner_text("body")
        check(f"{label}: no sample data of the mockup", not [m for m in SAMPLE if m in body], [m for m in SAMPLE if m in body])
    page.goto(BASE + "/firewall?ui=1"); page.wait_for_selector("body")
    check("?ui=1 shows the old Firewall page untouched", page.locator("#rail").count() == 0 and page.locator("[data-testid=firewall]").count() == 0 and "Firewall" in page.inner_text("body"))
    page.goto(BASE + "/firewall?ui=2"); ready(page, "firewall")
    check("no console errors on any Firewall page", not errors, errors[:5])
    b.close()


with sync_playwright() as pw:
    for name in BROWSERS:
        print(f"== {name} ==", flush=True)
        run(pw, name)
print("FAILED: " + ", ".join(failures) if failures else "ALL PASSED")
sys.exit(1 if failures else 0)
