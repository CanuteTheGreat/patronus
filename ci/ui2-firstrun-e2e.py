#!/usr/bin/env python3
"""First run in the new UI on a router with no account: the site opens at 'Welcome', every mistake gets a sentence,
creating the administrator leads to sign-in and then to the Overview.
Env: BASE_URL, FIRSTRUN_CODE (the setup code from the router's console), E2E_SHOTS (optional)."""
import os, sys
from playwright.sync_api import sync_playwright
BASE = os.environ["BASE_URL"].rstrip("/"); CODE = os.environ["FIRSTRUN_CODE"]; SHOTS = os.environ.get("E2E_SHOTS", "")
PW = "Correct-horse-battery-1"
fails = []
def check(n, ok, d=""):
    print(("PASS" if ok else "FAIL") + ": " + n + ("" if ok else "  " + str(d)[:400]), flush=True)
    if not ok: fails.append(n)
with sync_playwright() as p:
    b = p.chromium.launch(); page = b.new_context(ignore_https_errors=True, viewport={"width": 1440, "height": 900}).new_page()
    errs = []; page.on("pageerror", lambda e: errs.append(str(e)))
    page.goto(BASE + "/")
    page.wait_for_selector("[data-testid=firstrun-form]", timeout=15000)
    check("an install without an account opens at the first-run screen", "/first-run" in page.url, page.url)
    if SHOTS: os.makedirs(SHOTS, exist_ok=True); page.screenshot(path=SHOTS + "/firstrun-dark.png")
    f = lambda i, v: page.fill("#" + i, v)
    f("setup_code", "WRONG-CODE-0000"); f("username", "admin"); f("password", PW); f("confirm", PW); page.click("#go")
    page.wait_for_selector("#err.show"); check("wrong setup code: says where to find the right one", "console" in page.inner_text("#err"), page.inner_text("#err"))
    f("setup_code", CODE); f("password", "short"); f("confirm", "short"); page.click("#go")
    check("short password: says how long it must be", "12" in page.inner_text("#err"), page.inner_text("#err"))
    f("password", PW); f("confirm", PW + "x"); page.click("#go")
    check("different repeat: says the two differ", "differ" in page.inner_text("#err"), page.inner_text("#err"))
    f("confirm", PW); page.click("#go")
    page.wait_for_url("**/login**", timeout=20000)
    check("creating the administrator leads to sign-in", "/login" in page.url, page.url)
    page.fill("#u", "admin"); page.fill("#p", PW); page.click("#go")
    page.wait_for_selector("[data-testid=overview] .hero", timeout=30000)
    check("the new administrator signs in and sees the Overview", True)
    check("no script errors", not errs, errs)
    b.close()
print("FAILED: " + ", ".join(fails) if fails else "all checks passed"); sys.exit(1 if fails else 0)
