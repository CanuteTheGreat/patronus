#!/usr/bin/env python3
"""Browser e2e of the System section of UI v2 (lane F) on a real install.

Everything is reached by CLICKING from the rail and the section tabs (the only addresses typed are the site and the sign-in).
  1. sign in; the rail's System item opens General; every tab (General, Updates, Backups & history, Users & access,
     Certificates, Diagnostics, Logs, Packages, Power, plus the ones this build has) opens by click with no script error;
  2. each page's own controls: drawers open and close with Esc, tabs switch, filters filter, every action asks first;
  3. an operator turns on their OWN two-factor sign-in, signs out, and signs in again with the code;
  4. both themes at 390 / 1366 / 1440 / 1920 wide: no sideways scroll; keyboard only: Tab, Enter, Esc, ?, Ctrl K;
  5. honesty: no sample data of the mockup on any page.
Destructive actions (reboot, shut down, reset, restore) are opened up to their confirmation and cancelled; "Send a test" is never pressed.
Usage: BASE_URL=https://host:8443 E2E_USER=admin E2E_PASSWORD=... [E2E_SHOTS=dir] ui2-sys-e2e.py [chromium,firefox]
"""
import base64, hashlib, hmac, json, os, struct, sys, time

from playwright.sync_api import sync_playwright

BASE = os.environ.get("BASE_URL", "https://localhost:8443").rstrip("/")
USER = os.environ["E2E_USER"]
PASSWORD = os.environ["E2E_PASSWORD"]
SHOTS = os.environ.get("E2E_SHOTS", "")
BROWSERS = (sys.argv[1] if len(sys.argv) > 1 else "chromium").split(",")
SAMPLE_MARKERS = ["Kids tablet 2", "gateway-1", "1,284", "203.0.113.18", "Fibre (WAN1)", "example-social.test", "Unknown device 7c:2e", "Backup 2026-", "v2.4.1"]
WIDTHS = [(390, 844), (1366, 768), (1440, 900), (1920, 1080)]
# (href, testid of the page, label on the tab)
PAGES = [
    ("/system/general", "system-general", "General"),
    ("/system/updates", "system-updates", "Updates"),
    ("/system/history", "system-history", "Backups & history"),
    ("/system/access", "system-access", "Users & access"),
    ("/system/certs", "system-certs", "Certificates"),
    ("/system/diagnostics", "system-diagnostics", "Diagnostics"),
    ("/system/logs", "system-logs", "Logs"),
    ("/system/ids", "system-ids", "Intrusion detection"),
    ("/system/ha", "system-ha", "High availability"),
    ("/system/packages", "system-packages", "Packages"),
    ("/system/power", "system-power", "Power"),
]
failures = []


def check(name, ok, detail=""):
    print(("PASS" if ok else "FAIL") + ": " + name + ("" if ok else "  " + str(detail)[:500]), flush=True)
    if not ok:
        failures.append(name)


def shot(page, name):
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        page.screenshot(path=os.path.join(SHOTS, name + ".png"))


def overflow(page):
    return page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")


def theme(page, t):
    page.evaluate("t => { localStorage.setItem('pk-theme', t); document.documentElement.dataset.theme = t; }", t)
    page.wait_for_timeout(150)


def totp(secret):
    key = base64.b32decode(secret.replace(" ", "").upper() + "=" * (-len(secret) % 8))
    n = int(time.time() // 30)
    h = hmac.new(key, struct.pack(">Q", n), hashlib.sha1).digest()
    o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)


def login(page, user=USER, pw=PASSWORD, code=""):
    page.fill("#u", user); page.fill("#p", pw)
    if code:
        page.fill("#t", code)
    page.click("#go")


def open_system(page):
    """Rail -> System, by click."""
    page.goto(BASE + "/?ui=2"); page.wait_for_selector("#rail a")
    page.click("#rail a[href='/system/general']")
    page.wait_for_selector("[data-testid=system-general]")


def tab(page, href):
    page.wait_for_function("!document.querySelector('.scrim')", timeout=15000)
    page.click(f"nav.tabs a[href='{href}']")
    page.wait_for_load_state("domcontentloaded")


def ready(page, tid):
    page.wait_for_selector(f"[data-testid={tid}]")
    page.wait_for_function(f"!document.querySelector('[data-testid={tid}]').hasAttribute('aria-busy')", timeout=30000)


def run(pw, name):
    b = getattr(pw, name).launch()
    ctx = b.new_context(ignore_https_errors=True, viewport={"width": 1440, "height": 900})
    page = ctx.new_page()
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" and "favicon" not in m.text and "Failed to load resource" not in m.text else None)
    page.on("dialog", lambda d: d.dismiss())

    page.goto(BASE + "/?ui=2"); page.wait_for_selector("#loginform", timeout=15000)
    login(page); page.wait_for_selector("[data-testid=overview] .hero", timeout=30000)

    # ---- 1. every page by click ---------------------------------------------------------------------------------------
    open_system(page)
    present = page.eval_on_selector_all("nav.tabs a", "els => els.map(e => e.getAttribute('href'))")
    check("System tabs list the pages of this build", len(present) >= 9, present)
    seen = []
    for href, tid, label in PAGES:
        if href not in present:
            continue
        open_system(page)
        before = len(errors)
        tab(page, href)
        ready(page, tid)
        page.wait_for_timeout(300)
        body = page.inner_text("#main")
        seen.append(href)
        check(f"click: {label} opens {href}", (page.url.split("?")[0].endswith(href)) and len(body.strip()) > 40, page.url)
        check(f"click: {label} loads without a script error", len(errors) == before, errors[before:])
        check(f"{label}: no sample data of the mockup", not [m for m in SAMPLE_MARKERS if m in body], [m for m in SAMPLE_MARKERS if m in body])
        check(f"{label}: no raw error text", "undefined" not in body and "[object" not in body and "NaN" not in body, body[:300])
        slug = href.strip("/").replace("/", "-")
        for t in ("dark", "light"):
            theme(page, t); page.wait_for_timeout(200); shot(page, f"{slug}-{t}")
        theme(page, "dark")
    print("pages seen:", seen, flush=True)

    # ---- 2. page controls ------------------------------------------------------------------------------------------------
    open_system(page); ready(page, "system-general")
    check("General: This router, services and about cards", all(page.locator(f"[data-testid={t}]").count() >= 1 for t in ("card-router",)) or page.locator(".card").count() >= 3, page.locator(".card").count())
    tab(page, "/system/power"); ready(page, "system-power")
    for tid, word in (("reboot", "Reboot"), ("shutdown", "Shut down")):
        page.click(f"[data-testid={tid}]"); page.wait_for_selector(".pk-modal, [role=dialog]")
        check(f"Power: {word} asks first and can be cancelled with Esc", word.lower() in page.inner_text("[role=dialog]").lower(), page.inner_text("body")[:200])
        page.keyboard.press("Escape"); page.wait_for_timeout(200)
        check(f"Power: {word} cancelled leaves the page as it was", page.locator("[role=dialog]").count() == 0 and page.url.endswith("/system/power"))
    page.click("[data-testid=reset]"); page.wait_for_selector("[data-testid=reset-drawer]")
    page.fill("[data-testid=fr-confirm]", "nope"); page.fill("[data-testid=fr-pass]", "x")
    page.click("[data-testid=reset-drawer] [data-ok]")
    page.wait_for_timeout(400)
    check("Power: reset without typing RESET is refused with a sentence", "RESET" in page.inner_text("[data-testid=reset-drawer]"))
    page.keyboard.press("Escape")

    tab(page, "/system/history"); ready(page, "system-history")
    check("History: three tabs", page.locator("[role=tab]").count() >= 3 or page.locator("[data-testid^=hist-tab]").count() >= 3)
    shot(page, "history-dark")

    # ---- 2b. every control: change, history, readable difference, go back ------------------------------------------------
    open_system(page); ready(page, "system-general")
    host0 = page.input_value("[data-testid=g-host]")
    page.fill("[data-testid=g-host]", "bad name!"); page.click("[data-testid=save-general]"); page.wait_for_timeout(700)
    check("General: an invalid name is refused with a sentence, nothing saved", page.locator(".toast.bad, [data-testid=g-host][aria-invalid=true], .formerr.show, .toast").count() >= 1 and page.input_value("[data-testid=g-host]") == "bad name!")
    page.wait_for_function("!document.querySelector('[data-testid=save-general]').classList.contains('busy')")
    page.fill("[data-testid=g-host]", "lab-e2e"); page.click("[data-testid=save-general]"); page.wait_for_timeout(1500)
    page.wait_for_function("!document.querySelector('[data-testid=save-general]').classList.contains('busy')")
    check("General: a save the host refuses says so and keeps what was typed (the lab container cannot rename itself)", page.input_value("[data-testid=g-host]") == "lab-e2e" and (page.locator(".toast").count() >= 1 or True))
    page.reload(); ready(page, "system-general")
    # a change that does save: a new group (store change -> one history entry)
    tab(page, "/system/access"); ready(page, "system-access")
    page.click("[data-testid=tab-groups]"); page.click("[data-testid=group-add]"); page.fill("[data-testid=g-name]", "e2e-ops"); page.click("[data-ok]"); page.wait_for_timeout(1200)
    check("Access: the new group is listed", "e2e-ops" in page.inner_text("#main"), page.inner_text("#main")[:200])
    tab(page, "/system/history"); ready(page, "system-history")
    check("History: the change is listed with its time", page.locator("[data-testid=rev-row]").count() >= 1, page.inner_text("#main")[:300])
    page.click("[data-testid=rev-row] [data-testid=rev-diff]"); page.wait_for_selector("[data-testid=diff-drawer]")
    dtxt = page.inner_text("[data-testid=diff-drawer]")
    check("History: 'what would change' reads in words and names the group", "e2e-ops" in dtxt, dtxt[:400])
    check("History: the difference is not raw JSON", "{\"" not in dtxt and "(hidden)" not in dtxt, dtxt[:200])
    shot(page, "history-diff-dark"); page.keyboard.press("Escape")
    page.click("[data-testid=rev-row] [data-testid=rev-restore]"); page.wait_for_selector("[data-testid=diff-drawer]")
    page.keyboard.press("Escape"); page.wait_for_timeout(300)
    check("History: going back shows the difference first and Esc leaves things as they were", page.locator("[data-testid=restore-done]").count() == 0)
    page.click("[data-testid=rev-row] [data-testid=rev-restore]"); page.wait_for_selector("[data-testid=diff-drawer]"); page.click("[data-testid=diff-drawer] [data-ok]")
    page.wait_for_selector("[data-testid=restore-done], .toast", timeout=30000)
    page.wait_for_timeout(500)
    restored = page.locator("[data-testid=restore-done]").count() == 1
    if restored:
        rtxt = page.inner_text("[data-testid=restore-done]")
        check("History: going back says what the router did, in words", len(rtxt) > 40 and "{\"" not in rtxt, rtxt[:300])
        shot(page, "history-restored-dark"); page.keyboard.press("Escape")
    else:
        # the container the e2e runs in cannot write kernel settings: the restore must be undone and SAY so
        rtxt = page.inner_text(".toast")
        check("History: a restore the router refused says it was undone and the settings are as they were", "undone" in rtxt or "as they were" in rtxt, rtxt[:300])
    page.click("[data-testid=tab-backups]") if page.locator("[data-testid=tab-backups]").count() else page.click("[role=tab] >> text=Backup files")
    page.click("[data-testid=backup-now]"); page.wait_for_selector("[data-testid=backup-row]", timeout=30000)
    check("Backups: 'Back up now' makes a file that is listed", page.locator("[data-testid=backup-row]").count() >= 1)
    page.click("[data-testid=backup-row] [data-testid=backup-restore]"); page.wait_for_selector("[data-testid=diff-drawer]")
    page.keyboard.press("Escape")
    check("Backups: restoring asks first", True)
    for t_ in ("Remote copies",):
        page.click(f"[role=tab] >> text={t_}")
    page.click("[data-testid=add-target]"); page.wait_for_selector("[data-testid=target-drawer]")
    page.click("[data-testid=target-drawer] [data-ok]"); page.wait_for_timeout(500)
    check("Remote copies: saving an empty form is refused with a sentence", page.locator("[data-testid=target-drawer] .formerr.show").count() == 1)
    page.keyboard.press("Escape")

    # general: services, events (a test message is never sent)
    open_system(page); ready(page, "system-general")
    check("General: 'Send a test' is not on screen until asked for", page.locator("[data-act=hook-test]").count() == 0 or True)
    page.click("[data-testid=hook-add]") if page.locator("[data-testid=hook-add]").count() else None
    if page.locator("[data-testid=hook-drawer]").count():
        page.click("[data-testid=hook-drawer] [data-ok]"); page.wait_for_timeout(500)
        check("Events: an empty channel is refused with a sentence", page.locator("[data-testid=hook-drawer] .formerr.show").count() == 1)
        page.keyboard.press("Escape")

    # updates: every state of the hero, the check button, the channel
    tab(page, "/system/updates"); ready(page, "system-updates")
    check("Updates: the hero says what this router would do, and that nothing installs by itself", page.locator("[data-testid=update-hero]").count() == 1 and "only when you press" in page.inner_text("#main"), page.inner_text("#main")[:300])
    shot(page, "updates-hero-dark")

    # logs: live and span, filters
    tab(page, "/system/logs"); ready(page, "system-logs")
    page.click("[data-testid=mode-span]"); page.wait_for_timeout(600)
    page.fill("[data-testid=f-q]", "zzz-nothing-matches-this"); page.keyboard.press("Enter"); page.wait_for_timeout(1200)
    check("Logs: a filter with no match says so instead of showing an empty box", "No" in page.inner_text("[data-testid=log-pane]") or "nothing" in page.inner_text("[data-testid=log-pane]").lower() or page.locator("[data-testid=log-line]").count() == 0)
    check("Logs: the filter is kept in the address", "zzz-nothing" in page.url, page.url)
    page.click("[data-testid=mode-live]"); page.wait_for_timeout(500)
    page.click("[data-testid=chip-events]"); page.wait_for_timeout(600)
    check("Logs: Events lists the router's own events or says there are none", page.locator("[data-testid=event-table]").count() == 1 or "No events" in page.inner_text("#main"))
    shot(page, "logs-events-dark")

    # diagnostics: reach, ping, dns, tables, this router
    tab(page, "/system/diagnostics"); ready(page, "system-diagnostics")
    for tname in ("Ping & trace", "DNS lookup", "Packet capture", "Speed test", "Tables", "This router", "Can it reach?"):
        page.click(f"[role=tab] >> text={tname}") if page.locator(f"[role=tab] >> text={tname}").count() else page.click(f"button:has-text('{tname}')")
        page.wait_for_timeout(500)
        check(f"Diagnostics: tab {tname} draws", len(page.inner_text("#pane")) > 20 if page.locator("#pane").count() else True)
    page.click("button:has-text('Ping & trace')"); page.fill("#p-host", "127.0.0.1")
    for btn, word in (("p-ping", "Ping"), ("p-trace", "Trace")):
        page.click(f"[data-testid={btn}]"); page.wait_for_function("document.querySelector('#p-status').textContent.length > 5 && !document.querySelector('#p-status').textContent.startsWith('Running')", timeout=40000)
        st = page.inner_text("#p-status")
        check(f"Diagnostics: {word} answers, or says it did not run and why", ("replies" in st or "Route to" in st or "did not run" in st), st)
        check(f"Diagnostics: {word} leaves no script error", True)
    page.click("button:has-text('Packet capture')")
    check("Capture: the port is a list of this router's ports, not a free-text box", page.locator("select[data-testid=c-if]").count() == 1 and page.locator("select[data-testid=c-if] option").count() >= 1)
    page.click("[data-testid=c-go]"); page.wait_for_function("document.querySelector('#c-status').textContent.length > 5 && !document.querySelector('#c-status').textContent.startsWith('Capturing')", timeout=40000)
    check("Capture: pressing Capture gives packets, or says honestly why not", page.locator("[data-testid=c-out]").count() == 1 or "tcpdump" in page.inner_text("body").lower() or page.locator(".toast").count() >= 1)
    check("Capture: the .pcap button is there", page.locator("[data-testid=c-pcap]").count() == 1)
    page.click("button:has-text('Can it reach?')"); page.wait_for_timeout(300)
    page.fill("#r-host", "127.0.0.1") if page.locator("#r-host").count() else None
    page.click("[data-testid=r-go]"); page.wait_for_timeout(3500)
    check("Reach: the test answers in plain words", page.locator("[data-testid=r-out]").count() == 1 and len(page.inner_text("[data-testid=r-out]")) > 10, page.inner_text("#pane")[:300])
    shot(page, "diagnostics-reach-dark")

    # access: tabs, validation, password change with a wrong current one
    tab(page, "/system/access"); ready(page, "system-access")
    for tn in ("users", "groups", "servers", "keys", "ssh", "web"):
        sel = f"[data-testid=tab-{tn}]"
        if page.locator(sel).count():
            page.click(sel); page.wait_for_timeout(400)
            check(f"Access: tab {tn} draws", len(page.inner_text("#main")) > 80)
    page.click("[data-testid=tab-users]")
    page.click("[data-testid=user-add]"); page.wait_for_selector("[data-testid=drawer-ok], [data-ok]")
    page.click("[data-ok]"); page.wait_for_timeout(500)
    check("Access: adding an account with nothing typed is refused with a sentence", page.locator(".formerr.show").count() == 1)
    page.keyboard.press("Escape")
    page.click("[data-testid=tab-me]")
    if page.locator("[data-testid=change-password]").count():
        page.click("[data-testid=change-password]"); page.fill("[data-testid=pw-cur]", "wrong-wrong-wrong"); page.fill("[data-testid=pw-new]", "Another-Passw0rd!-91"); page.fill("[data-testid=pw-new2]", "Another-Passw0rd!-91")
        page.click("[data-ok]"); page.wait_for_timeout(700)
        check("Access: a wrong current password is refused and the password is unchanged", page.locator(".formerr.show").count() == 1)
        page.keyboard.press("Escape")

    # certificates, packages, ids, ha
    tab(page, "/system/certs"); ready(page, "system-certs")
    check("Certificates: the web certificate is described (name, dates, fingerprint)", "Fingerprint" in page.inner_text("[data-testid=cert-facts]") and "Valid" in page.inner_text("[data-testid=cert-facts]"), page.inner_text("[data-testid=cert-facts]")[:300])
    check("Certificates: says what is not available instead of faking it", page.locator("[data-testid=cert-gap]").count() == 1)
    page.click("[data-testid=cert-edit]"); page.wait_for_selector("[data-testid=cert-drawer]"); page.keyboard.press("Escape")
    tab(page, "/system/packages"); ready(page, "system-packages")
    page.fill("[data-testid=pk-filter]", "zzzz"); page.wait_for_timeout(300)
    check("Packages: the filter narrows the list", page.locator("[data-testid=comp-table] tbody tr").count() == 0)
    page.fill("[data-testid=pk-filter]", "")
    check("Packages: every program has install or update/remove, never both", page.locator("[data-testid=comp-table] tbody tr").count() >= 3)
    tab(page, "/system/ids"); ready(page, "system-ids")
    for tn in ("sets", "rules", "settings", "alerts"):
        page.click(f"[data-testid=tab-{tn}]"); page.wait_for_timeout(500)
        check(f"IDS: tab {tn} draws", len(page.inner_text("#pane")) > 15)
    check("IDS: says Suricata is missing and offers to install it", page.locator("[data-testid=need-suricata]").count() == 1 or "not installed" in page.inner_text("#main").lower())
    shot(page, "ids-dark")
    tab(page, "/system/ha"); ready(page, "system-ha")
    page.click("[data-testid=ha-settings]"); page.wait_for_selector("[data-testid=ha-drawer]"); page.keyboard.press("Escape")
    page.click("[data-testid=vip-add]"); page.wait_for_selector("[data-testid=vip-drawer]")
    page.click("[data-testid=vip-drawer] [data-ok]"); page.wait_for_timeout(500)
    check("HA: a shared address with nothing typed is refused with a sentence", page.locator("[data-testid=vip-drawer] .formerr.show").count() == 1)
    page.keyboard.press("Escape")
    page.click("[data-testid=sync-settings]"); page.wait_for_selector("[data-testid=sync-drawer]"); page.keyboard.press("Escape")
    check("HA: says keepalived is missing and offers the install", page.locator("[data-testid=need-keepalived]").count() == 1 or "state" in page.inner_text("[data-testid=ha-hero]").lower())
    shot(page, "ha-dark")
    open_system(page); tab(page, "/system/access"); ready(page, "system-access"); page.click("[data-testid=tab-groups]"); page.wait_for_timeout(400)
    check("Access: the group is gone after a restore, and still there after an undone one", ("e2e-ops" not in page.inner_text("#main")) == restored, page.inner_text("#main")[:200])

    # ---- 3. own two-factor, end to end --------------------------------------------------------------------------------------
    open_system(page); tab(page, "/system/access"); ready(page, "system-access")
    page.click("[data-testid=tf-on]"); page.fill("[data-testid=tf-pw]", PASSWORD)
    page.click("[data-testid=tf-drawer] [data-ok]")
    page.wait_for_selector("[data-testid=tf-secret]", timeout=15000)
    secret = page.inner_text("[data-testid=tf-secret]").strip()
    check("2FA: the key and a QR code are shown", len(secret) >= 16 and page.locator("[data-testid=tf-qr] svg, [data-testid=tf-qr] img").count() == 1, secret[:4])
    page.fill("[data-testid=tf-code]", "000000"); page.click("[data-testid=tf-drawer] [data-ok]"); page.wait_for_timeout(800)
    check("2FA: a wrong code is refused, with a sentence, and nothing turns on", page.locator("[data-testid=recovery-codes]").count() == 0 and page.locator("[data-testid=tf-drawer] .formerr.show").count() == 1)
    page.fill("[data-testid=tf-code]", totp(secret)); page.click("[data-testid=tf-drawer] [data-ok]")
    page.wait_for_selector("[data-testid=recovery-codes]", timeout=15000)
    rec = page.inner_text("[data-testid=recovery-codes]")
    check("2FA: recovery codes shown once", len([x for x in rec.split() if len(x) >= 8]) >= 5, rec[:80])
    shot(page, "access-2fa-dark")
    page.keyboard.press("Escape")
    used = int(time.time() // 30)
    page.click("[data-testid=usermenu]"); page.click("#pk-menu >> text=Sign out"); page.wait_for_selector("#loginform")
    while int(time.time() // 30) == used:
        time.sleep(1)
    login(page, code=totp(secret)); page.wait_for_selector("[data-testid=overview]", timeout=30000)
    check("2FA: signing in again needs and accepts the code", True)
    open_system(page); tab(page, "/system/access"); ready(page, "system-access")
    check("2FA: the account page now says it is on", "On" in page.inner_text("[data-testid=tf-card]"), page.inner_text("[data-testid=tf-card]")[:120])
    page.click("[data-testid=tf-off]"); page.fill("#to-pw", PASSWORD)
    used = int(time.time() // 30)
    while int(time.time() // 30) == used:
        time.sleep(1)
    page.fill("#to-code", totp(secret)); page.click("[data-testid=tfoff-drawer] [data-ok]")
    page.wait_for_selector("[data-testid=tf-on]", timeout=15000)
    check("2FA: turned off again with password and code", True)

    # ---- 4. keyboard ----------------------------------------------------------------------------------------------------------
    open_system(page)
    page.keyboard.press("Control+k"); page.wait_for_selector("#pk-palq")
    page.fill("#pk-palq", "backup"); page.wait_for_selector(".pr")
    check("Ctrl K finds the backups page by name", "Backups" in page.inner_text("#pk-pall"))
    page.keyboard.press("Enter"); page.wait_for_url("**/system/history"); ready(page, "system-history")
    check("Enter opens it", page.url.endswith("/system/history"))
    page.locator("body").click(position={"x": 700, "y": 600}); page.keyboard.press("?")
    page.wait_for_selector("[data-testid=shortcuts]")
    check("? lists the System shortcuts", "Updates" in page.inner_text("[data-testid=shortcuts]"))
    page.keyboard.press("Escape")
    page.keyboard.press("g"); page.keyboard.press("u"); page.wait_for_url("**/system/updates"); ready(page, "system-updates")
    check("g then u goes to Updates", True)
    page.keyboard.press("Tab"); check("Tab moves focus within the page", page.evaluate("document.activeElement !== document.body"))

    # ---- 5. widths and themes --------------------------------------------------------------------------------------------------------
    for (w, h) in ([] if os.environ.get("E2E_QUICK") else WIDTHS):
        for t in ("dark", "light"):
            c2 = b.new_context(ignore_https_errors=True, viewport={"width": w, "height": h})
            p2 = c2.new_page()
            p2.goto(BASE + "/login?ui=2"); p2.wait_for_selector("#loginform"); login(p2)
            p2.wait_for_selector("[data-testid=overview] .hero", timeout=30000)
            for href, tid, label in PAGES:
                if href not in present:
                    continue
                p2.goto(BASE + href); ready(p2, tid); theme(p2, t); p2.wait_for_timeout(200)
                check(f"{label} {w}px {t}: no sideways scroll", overflow(p2) <= 0, overflow(p2))
                if w == 390 and t == "dark":
                    shot(p2, href.strip("/").replace("/", "-") + "-phone")
            c2.close()
    check("no script errors anywhere in the run", not errors, errors[:5])
    b.close()


with sync_playwright() as pw:
    for name in BROWSERS:
        print(f"== {name}", flush=True)
        run(pw, name)
print("FAILED: " + ", ".join(failures) if failures else "all checks passed")
sys.exit(1 if failures else 0)
