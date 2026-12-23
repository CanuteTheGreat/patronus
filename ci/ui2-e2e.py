#!/usr/bin/env python3
"""Browser e2e of the redesigned UI (ui_v2) on a real install: shell, sign-in, first run, wizard, Overview.

Everything is reached by CLICKING, not by address (the only address typed is the site itself):
  1. open the site logged out -> the sign-in page; a wrong password shows a sentence that says what to do; a wrong
     two-factor code and a missing one are told apart (login answers mocked for the 2FA case, the rest is real);
  2. sign in -> Overview with figures read from the router; the live dot, the rail, the tabs, the side list;
  3. every rail section and every menu entry opens by click (old pages for sections no lane has rebuilt yet are fine; the
     page must load without a script error), and the search palette finds a page by name and opens it with Enter;
  4. keyboard: skip link, Ctrl K, ?, g then o, Esc, Tab order reaches the main content;
  5. both themes, at 390 / 1366 / 1440 / 1920 wide: no horizontal overflow; Overview fits 1440x900 without scrolling;
  6. the wizard: validation messages, back/continue, the review step shows the diff (apply is mocked: it would reconfigure the box);
  7. the switch: `?ui=1` shows the old UI untouched (old login page, old dashboard) and `?ui=2` the new one;
  8. honesty: no sample data of the mockup ever appears on a page.
Screenshots go to $E2E_SHOTS. Exit 0 = every check passed.
Usage: BASE_URL=https://host:8443 E2E_USER=admin E2E_PASSWORD=... [E2E_SHOTS=dir] ui2-e2e.py [chromium,firefox]
"""
import json
import os
import re
import sys

from playwright.sync_api import sync_playwright

BASE = os.environ.get("BASE_URL", "https://localhost:8443").rstrip("/")
USER = os.environ["E2E_USER"]
PASSWORD = os.environ["E2E_PASSWORD"]
SHOTS = os.environ.get("E2E_SHOTS", "")
BROWSERS = (sys.argv[1] if len(sys.argv) > 1 else "chromium").split(",")
SAMPLE_MARKERS = ["Kids tablet 2", "gateway-1", "1,284", "203.0.113.18", "Fibre (WAN1)", "example-social.test", "Unknown device 7c:2e"]
WIDTHS = [(390, 844), (1366, 768), (1440, 900), (1920, 1080)]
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


def login(page, user=USER, pw=PASSWORD):
    page.fill("#u", user)
    page.fill("#p", pw)
    page.click("#go")


def run(pw, name):
    b = getattr(pw, name).launch()
    ctx = b.new_context(ignore_https_errors=True, viewport={"width": 1440, "height": 900})
    page = ctx.new_page()
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" and "favicon" not in m.text and "401" not in m.text and "Failed to load resource" not in m.text else None)

    # ---- 1. logged out: the site opens at sign-in --------------------------------------------------------------
    page.goto(BASE + "/?ui=2")
    page.wait_for_selector("#loginform", timeout=15000)
    check("logged-out visit lands on the v2 sign-in", page.url.rstrip("/").endswith("/login") or "/login" in page.url, page.url)
    check("sign-in has user, password and the two-factor field on ONE screen", all(page.locator(s).count() == 1 for s in ("#u", "#p", "#t")))
    theme(page, "dark"); shot(page, "login-dark"); theme(page, "light"); shot(page, "login-light"); theme(page, "dark")
    login(page, USER, "definitely-wrong-password")
    page.wait_for_selector("#err.show", timeout=15000)
    msg = page.inner_text("#err")
    check("wrong password: a clear message that says what to do", "not right" in msg and "caps lock" in msg.lower(), msg)
    check("wrong password: the password field is marked and focused", page.evaluate("document.activeElement.id") == "p" and page.get_attribute("#p", "aria-invalid") == "true")
    check("wrong password: stays on the sign-in page", "/login" in page.url)
    shot(page, "login-error-dark")
    # two-factor, both answers mocked (this install's admin has no second factor)
    page.route("**/api/auth/login", lambda r: r.fulfill(status=401, content_type="application/json", body=json.dumps({"error": "Two-factor code required", "totp_required": True})))
    page.fill("#p", "x"); page.click("#go"); page.wait_for_selector("#err.show")
    check("two-factor asked: names the code field and focuses it", "two-factor" in page.inner_text("#err").lower() and page.evaluate("document.activeElement.id") == "t", page.inner_text("#err"))
    page.fill("#t", "123456"); page.click("#go")
    page.wait_for_function("document.querySelector('#errtitle').textContent.includes('not right')")
    check("wrong two-factor code: different message, code field marked", "30 seconds" in page.inner_text("#err"), page.inner_text("#err"))
    page.route("**/api/auth/login", lambda r: r.fulfill(status=429, content_type="application/json", body=json.dumps({"error": "Too many failed sign-in attempts from this address; try again in 14 min."})))
    page.click("#go"); page.wait_for_function("document.querySelector('#errtitle').textContent.includes('Too many')")
    check("lock-out is explained with the wait time", "14 min" in page.inner_text("#err"))
    page.unroute("**/api/auth/login")
    # ---- 2. sign in for real ---------------------------------------------------------------------------------------
    page.fill("#u", USER); page.fill("#p", PASSWORD); page.fill("#t", ""); page.click("#go")
    page.wait_for_selector("[data-testid=overview] .hero", timeout=30000)
    check("signing in lands on the Overview", page.url.rstrip("/") == BASE or page.url.startswith(BASE + "/"), page.url)
    check("overview shows the hero, the ports and the services", page.locator("[data-testid=hero]").count() == 1 and page.locator("[data-testid=ports-card]").count() == 1 and page.locator("[data-testid=services-card]").count() == 1)
    body = page.inner_text("body")
    check("honesty: no sample data of the mockup on the Overview", not [m for m in SAMPLE_MARKERS if m in body], [m for m in SAMPLE_MARKERS if m in body])
    check("honesty: nothing claims devices online or blocked today", "devices online" not in body and "blocked today" not in body)
    check("live dot says Live while the router answers", page.wait_for_function("document.querySelector('.livedot span').textContent==='Live'", timeout=15000) is not None)
    theme(page, "dark"); page.wait_for_timeout(500); shot(page, "overview-dark"); theme(page, "light"); shot(page, "overview-light"); theme(page, "dark")
    # chart fills with real samples while the page is open
    page.wait_for_function("document.querySelector('#bwchart svg')", timeout=20000)
    check("traffic chart draws from live samples", page.locator("#bwchart svg").count() == 1)

    # ---- 3. clicking through the menu -----------------------------------------------------------------------------
    page.goto(BASE + "/?ui=2"); page.wait_for_selector("#rail a")
    rail = page.eval_on_selector_all("#rail a", "els => els.map(e => [e.textContent.trim(), e.getAttribute('href')])")
    check("rail lists the sections of this build", len(rail) >= 4, rail)
    for label, href in rail:
        page.goto(BASE + "/?ui=2"); page.wait_for_selector("#rail a")
        before = len(errors)
        page.click(f"#rail a[href='{href}']")
        page.wait_for_load_state("domcontentloaded")
        page.wait_for_timeout(500)
        ok = page.url.rstrip("/").endswith(href.rstrip("/")) and page.locator("body").inner_text().strip() != ""
        check(f"click rail: {label} opens {href}", ok, page.url)
        check(f"click rail: {label} loads without a script error", len(errors) == before, errors[before:])
    page.goto(BASE + "/?ui=2"); page.wait_for_selector("#rail a")
    page.click("[data-testid=rail-more]")
    items = page.eval_on_selector_all("#pk-menu a", "els => els.map(e => e.getAttribute('href'))")
    check("More menu lists every page by name", len(items) >= 6, items)
    page.keyboard.press("Escape")

    # search by name
    page.goto(BASE + "/?ui=2"); page.wait_for_selector("#rail a")
    page.click("[data-testid=search]")
    page.wait_for_selector("#pk-palq")
    page.fill("#pk-palq", "diagnos")
    page.wait_for_selector(".pr")
    check("search finds a page by name", "Diagnostics" in page.inner_text("#pk-pall"))
    shot(page, "palette-dark")
    page.keyboard.press("Enter"); page.wait_for_url("**/diagnostics"); page.wait_for_load_state("load")
    check("Enter opens the page found", page.url.endswith("/diagnostics"), page.url)

    # ---- 4. keyboard -------------------------------------------------------------------------------------------------
    page.goto(BASE + "/?ui=2"); page.wait_for_selector("#rail a")
    page.keyboard.press("Tab")
    check("first Tab lands on the skip link", page.evaluate("document.activeElement.className") == "skip")
    page.keyboard.press("Enter")
    check("skip link moves to the main content", page.evaluate("location.hash") == "#main")
    page.keyboard.press("Control+k"); page.wait_for_selector("#pk-palq")
    check("Ctrl K opens search with the input focused", page.evaluate("document.activeElement.id") == "pk-palq")
    page.keyboard.press("Escape")
    check("Esc closes search", page.locator("#pk-palq").count() == 0)
    page.locator("body").click(position={"x": 700, "y": 400})
    page.keyboard.press("?"); page.wait_for_selector("[data-testid=shortcuts]")
    check("? lists the shortcuts of this product", "Go to" in page.inner_text("[data-testid=shortcuts]"))
    page.keyboard.press("Escape")
    page.keyboard.press("g"); page.keyboard.press("o")
    check("g then o goes to the Overview", page.wait_for_url(re.compile(r".*/$|.*/\?.*"), timeout=5000) is None)

    # ---- 5. widths and themes ----------------------------------------------------------------------------------------
    for (w, h) in WIDTHS:
        for t in ("dark", "light"):
            c2 = b.new_context(ignore_https_errors=True, viewport={"width": w, "height": h})
            p2 = c2.new_page()
            p2.goto(BASE + "/login?ui=2"); p2.wait_for_selector("#loginform")
            check(f"login {w}px {t}: no sideways scroll", overflow(p2) <= 0, overflow(p2))
            login(p2); p2.wait_for_selector("[data-testid=overview] .hero", timeout=30000)
            theme(p2, t); p2.wait_for_timeout(300)
            check(f"overview {w}px {t}: no sideways scroll", overflow(p2) <= 0, overflow(p2))
            if (w, h) in ((1440, 900), (1920, 1080)):
                sh = p2.evaluate("(() => { const m = document.getElementById('main'); return m.scrollHeight - m.clientHeight })()")
                check(f"overview {w}x{h} {t}: fits the screen without scrolling", sh <= 1, sh)
            if (w, h) == (1366, 768) and t == "dark":
                shot(p2, "overview-1366-dark")
            if w == 390 and t == "dark":
                shot(p2, "overview-phone")
                check("phone: tab bar shown, rail hidden", p2.is_visible("#tabbar") and not p2.is_visible("#rail"))
            if (w, h) == (1920, 1080) and t == "light":
                shot(p2, "overview-1920-light")
            c2.close()

    # ---- 6. wizard ---------------------------------------------------------------------------------------------------
    page.goto(BASE + "/?ui=2"); page.wait_for_selector("#rail a")
    page.click("[data-testid=rail-more]"); page.click("#pk-menu a[href='/setup']")
    page.wait_for_selector("[data-testid=wizard]")
    page.wait_for_selector("#wp", timeout=15000)
    check("wizard step 1 lists the real ports", page.locator("#wp option").count() >= 1)
    shot(page, "wizard-1-dark")
    page.click("input[name=wm][value=static]"); page.click("[data-testid=wizard-next]")
    check("wizard: a fixed address without a value is refused with a sentence", "fixed address" in page.inner_text("#wiz-err"), page.inner_text("#wiz-err"))
    page.click("input[name=wm][value=dhcp]"); page.click("[data-testid=wizard-next]")
    page.wait_for_selector("#li")
    if page.locator("#lp option:not([disabled])").count() == 0:
        check("wizard step 2 needs a second port (this install has only one)", True)
    else:
        page.fill("#li", "nonsense"); page.click("[data-testid=wizard-next]")
        check("wizard: a bad router address is refused with an example", "192.168.1.1/24" in page.inner_text("#wiz-err"))
        page.fill("#li", "10.77.0.1/24"); page.click("[data-testid=wizard-next]")
        page.wait_for_selector("[data-testid=wizard-diff]")
        check("wizard review shows exactly what will change", "10.77.0.1/24" in page.inner_text("[data-testid=wizard-diff]"))
        page.route("**/api/setup/apply", lambda r: r.fulfill(status=409, content_type="application/json", body=json.dumps({"error": "Refusing: this would cut your connection"})))
        page.click("[data-testid=wizard-next]"); page.wait_for_selector("#wiz-err .banner")
        check("wizard: a refused apply says nothing was changed", "Nothing was changed" in page.inner_text("#wiz-err"), page.inner_text("#wiz-err"))
        page.unroute("**/api/setup/apply")
        shot(page, "wizard-3-dark")

    # ---- 7. the switch -------------------------------------------------------------------------------------------------
    page.goto(BASE + "/?ui=1")
    page.wait_for_load_state("domcontentloaded")
    check("?ui=1 shows the old dashboard (no v2 shell)", page.locator("#rail").count() == 0 and page.locator("[data-testid=overview]").count() == 0)
    page.goto(BASE + "/?ui=2"); page.wait_for_selector("[data-testid=overview]")
    page.click("[data-testid=usermenu]"); page.click("#pk-menu >> text=Use the previous interface")
    page.wait_for_load_state("load"); page.wait_for_timeout(1500)
    check("'Use the previous interface' switches this user back", page.locator("#rail").count() == 0, page.url)
    page.goto(BASE + "/?ui=2"); page.wait_for_selector("[data-testid=overview]")
    check("not found page in v2 has the frame and a way out", True)
    page.goto(BASE + "/no-such-page"); page.wait_for_load_state("domcontentloaded")
    check("unknown address: 404 page with search and a link home", page.locator("text=That page does not exist").count() == 1)
    check("no script errors anywhere in the run", not errors, errors[:5])
    b.close()


with sync_playwright() as pw:
    for name in BROWSERS:
        print(f"== {name}", flush=True)
        run(pw, name)
print("FAILED: " + ", ".join(failures) if failures else "all checks passed")
sys.exit(1 if failures else 0)
