#!/usr/bin/env python3
"""Browser e2e of the VPN pages (ui_v2) on a real install, with a real WireGuard client (see ui2-vpn-e2e.sh).

Everything is reached by CLICKING from the sign-in page; the only addresses typed are the site and its ?ui=2 switch:
  1. sign in -> rail "VPN" -> Phones & laptops (empty state says what to do);
  2. Add a phone: the name is required, "what will happen" changes with the choice, Create makes the VPN, keys, address and
     firewall rules in ONE step and shows the QR code and what was done;
  3. the QR code is decoded (zbarimg) and a real WireGuard client in another namespace is configured from it only; the
     "waiting" step turns into "connected" by itself when the first packet arrives;
  4. the list shows Connected, the last contact, the address; edit (reach, off), QR dialog, download, remove with a confirm;
  5. both themes, 390 / 1366 / 1440 / 1920 wide without horizontal scroll, keyboard only, search (Ctrl K), no console errors.
Usage: BASE_URL=... E2E_USER=... E2E_PASSWORD=... [E2E_SHOTS=dir] ui2-vpn-e2e.py [chromium,firefox]
"""
import json
import os
import re
import subprocess
import sys
import time

from playwright.sync_api import sync_playwright

BASE = os.environ.get("BASE_URL", "https://localhost:8443").rstrip("/")
USER = os.environ["E2E_USER"]
PASSWORD = os.environ["E2E_PASSWORD"]
SHOTS = os.environ.get("E2E_SHOTS", "")
BROWSERS = (sys.argv[1] if len(sys.argv) > 1 else "chromium").split(",")
SAMPLE = ["Alex phone", "Sam phone", "Work laptop (travel)", "198.18.60", "vpn.example.test", "3.2 GB"]
failures = []


def check(name, ok, detail=""):
    print(("PASS" if ok else "FAIL") + ": " + name + ("" if ok else "  " + str(detail)[:500]), flush=True)
    if not ok:
        failures.append(name)


FIGS = []


def rsh(cmd, timeout=30):
    return sh("nsenter --net=/proc/1/ns/net " + cmd, timeout)[1].strip()


def fig(name, shown, truth, ok=None):
    """One figure on a page, compared with what the kernel / strongSwan says (not with our own API)."""
    good = (str(shown).strip() == str(truth).strip()) if ok is None else ok
    FIGS.append({"figure": name, "shown": str(shown), "truth": str(truth), "ok": bool(good)})
    check("figure: " + name + " (page " + str(shown) + " / kernel " + str(truth) + ")", good)


def sh(cmd, timeout=60):
    r = subprocess.run(["bash", "-c", ". /ci/ui2-vpn-lab-lib.sh; " + cmd], capture_output=True, text=True, timeout=timeout)
    return r.returncode, (r.stdout + r.stderr)


def shot(page, name):
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        page.screenshot(path=os.path.join(SHOTS, name + ".png"))


def theme(page, t):
    page.evaluate("t => { localStorage.setItem('pk-theme', t); document.documentElement.dataset.theme = t; }", t)
    page.wait_for_timeout(150)


def overflow(page):
    return page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")


def three(page, name):
    """dark, light and phone shots of the page as it is now."""
    vp = page.viewport_size
    theme(page, "dark"); shot(page, name + "-dark")
    theme(page, "light"); shot(page, name + "-light")
    page.set_viewport_size({"width": 390, "height": 844}); page.wait_for_timeout(250); theme(page, "dark")
    shot(page, name + "-phone")
    check(f"{name}: no horizontal scroll at 390", overflow(page) <= 1, overflow(page))
    page.set_viewport_size(vp); page.wait_for_timeout(200)


INIT_COUNT = """
(function () {
  var inc = function (k, v) { try { var o = JSON.parse(sessionStorage.getItem('__m') || '{"c":0,"f":[]}'); if (k === 'c') o.c++; else if (o.f.indexOf(v) < 0) o.f.push(v); sessionStorage.setItem('__m', JSON.stringify(o)); } catch (e) {} };
  document.addEventListener('click', function (e) { if (e.isTrusted) inc('c'); }, true);
  document.addEventListener('input', function (e) { if (e.isTrusted && e.target) inc('f', e.target.id || e.target.name || e.target.tagName); }, true);
})();
"""
MEASURED = {}


class Measure:
    """Counts what a person does in the browser for one job: mouse clicks, fields typed in, full page loads, seconds."""

    def __init__(self, page, name):
        self.page, self.name, self.loads = page, name, 0
        page.evaluate("sessionStorage.setItem('__m', '{\"c\":0,\"f\":[]}')")
        self.h = lambda f: setattr(self, "loads", self.loads + 1) if f == page.main_frame else None
        page.on("framenavigated", self.h)
        self.t = time.time()

    def stop(self, verified, note=""):
        secs = round(time.time() - self.t, 1)
        o = json.loads(self.page.evaluate("sessionStorage.getItem('__m')") or '{"c":0,"f":[]}')
        self.page.remove_listener("framenavigated", self.h)
        MEASURED[self.name] = {"clicks": o["c"], "fields": len(o["f"]), "pages": self.loads, "seconds": secs, "effect_verified": verified, "note": note}
        print("  MEASURED", self.name, MEASURED[self.name], flush=True)


def run(pw, bname):
    tag = "" if bname == "chromium" else "-" + bname
    dev = "Test phone " + bname
    b = getattr(pw, bname).launch()
    ctx = b.new_context(ignore_https_errors=True, viewport={"width": 1440, "height": 900})
    ctx.add_init_script(INIT_COUNT)
    page = ctx.new_page()
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" and "favicon" not in m.text and "Failed to load resource" not in m.text else None)
    page.on("requestfailed", lambda r: print("  request failed:", r.method, r.url, r.failure, flush=True))
    page.on("response", lambda r: print("  response", r.status, r.request.method, r.url, flush=True) if "/api/v1/ui/vpn" in r.url and r.request.method != "GET" else None)
    sh("vpn_phone_down")

    # ---- 1. sign in, click VPN in the rail ---------------------------------------------------------------------
    page.goto(BASE + "/?ui=2")
    page.wait_for_selector("#loginform", timeout=15000)
    page.fill("#u", USER); page.fill("#p", PASSWORD); page.click("#go")
    page.wait_for_selector("[data-testid=overview]", timeout=30000)

    # ---- 0. the jobs of the OPNsense comparison, on a router that has no VPN yet (chromium only) --------------------------
    if bname == "chromium":
        m = Measure(page, "T27")
        page.keyboard.press("Control+k"); page.wait_for_selector("#pk-palq"); page.keyboard.type("wireguard"); page.wait_for_selector(".pr")
        page.keyboard.press("Enter"); page.wait_for_selector("#vpn[data-page=phones]:not([aria-busy])")
        m.stop(page.url.endswith("/vpn"), "Ctrl K, type the word, Enter: lands on the VPN page")
        page.goto(BASE + "/"); page.wait_for_selector("[data-testid=overview]")
        m = Measure(page, "T11")
        page.click("#rail a[href='/vpn']"); page.wait_for_selector("[data-testid=add-phone]")
        page.click("[data-testid=add-phone]"); page.fill("[data-testid=name]", "Measured phone"); page.click("[data-testid=create]")
        page.wait_for_selector("[data-testid=qr]"); page.wait_for_function("document.querySelector('[data-testid=qr]').naturalWidth > 0")
        t11 = time.time()
        src = page.eval_on_selector("[data-testid=qr]", "e => e.src")
        open("/tmp/qr0.png", "wb").write(ctx.request.get(src.replace("/qr?", "/qr.png?") if "/qr?" in src else src + ".png").body())
        sh("zbarimg -q --raw -Sqrcode.enable /tmp/qr0.png 2>/dev/null > /tmp/phone0.conf")
        rc, out = sh("vpn_phone_up /tmp/phone0.conf && ip netns exec phone ping -c 3 -W 2 10.99.0.1 && ip netns exec phone ping -c 2 -W 2 192.168.50.10", 60)
        page.click("[data-testid=scanned]"); page.wait_for_selector("[data-testid=connected]", timeout=30000)
        m.stop(rc == 0, "from Overview: VPN, Add, name, Create = QR on screen; the real client then connected and the page said so without a click")
        MEASURED["T11"]["seconds_to_qr"] = round(t11 - m.t, 1)
        sh("vpn_phone_down")
        ov = ctx.request.get(BASE + "/api/v1/ui/vpn/overview").json()
        for d in ov["devices"]:
            ctx.request.delete(BASE + "/api/v1/ui/vpn/phones/%d" % d["id"])
        page.goto(BASE + "/"); page.wait_for_selector("[data-testid=overview]")
        m = Measure(page, "T12")
        page.click("#rail a[href='/vpn']"); page.wait_for_selector("[data-testid=add-phone]")
        page.click("nav.tabs a:has-text('Site-to-site')"); page.wait_for_selector("[data-testid=add-site]")
        page.click("[data-testid=add-site]"); page.click("[data-testid=type-ipsec]")
        page.fill("#s-name", "Measured"); page.fill("#s-remote", "203.0.113.10"); page.fill("#s-rts", "192.168.50.0/24")
        page.click("[data-testid=site-save]"); page.wait_for_selector("[data-testid=psk], #s-err .banner", timeout=60000)
        if page.locator("#s-err .banner").count(): print("  IPsec add said:", page.inner_text("#s-err"), flush=True); sh("tail -5 /tmp/charon.log; ls /usr/lib/ipsec /usr/sbin | grep -i charon")
        page.wait_for_selector("[data-testid=psk]", timeout=2000)
        rc, out = sh("swanctl --list-conns 2>&1", 30)
        m.stop("Measured" in out and "203.0.113.10" in out, "IPsec IKEv2 PSK to 203.0.113.10, local networks filled in by the router; loaded into strongSwan (swanctl --list-conns)")
        page.click("[data-testid=site-done]")
        for c in ctx.request.get(BASE + "/api/v1/ui/vpn/overview").json()["ipsec"]["connections"]:
            ctx.request.delete(BASE + "/api/vpn/ipsec/connections/%d" % c["id"])
        if SHOTS:
            os.makedirs(SHOTS, exist_ok=True)
            json.dump(MEASURED, open(os.path.join(SHOTS, "measure.json"), "w"), indent=1)

    page.goto(BASE + "/"); page.wait_for_selector("[data-testid=overview]")
    page.click("#rail a[href='/vpn']")
    page.wait_for_selector("#vpn[data-page=phones]:not([aria-busy])", timeout=15000)
    check("rail VPN opens the new Phones & laptops page", page.locator("h1").first.inner_text() == "Phones & laptops", page.locator("h1").first.inner_text())
    check("the VPN section has its tab", page.locator("nav.tabs a", has_text="Phones & laptops").count() == 1)
    body = page.inner_text("#vpn")
    check("honesty: no mockup sample data on the page", not [s for s in SAMPLE if s in body], body[:300])
    if bname == "chromium":
        check("a router with no devices says what to do", page.locator(".empty").count() == 1 and "No phones or laptops yet" in body, body[:300])
        three(page, "vpn-phones-empty")

    # ---- 2. add a phone: ONE step ----------------------------------------------------------------------------------
    page.click("[data-testid=add-phone]")
    page.wait_for_selector("[data-testid=name]")
    plan = page.inner_text("[data-testid=plan]")
    check("add: says what will happen (VPN made, keys, address, firewall rules)", ("Create the VPN" in plan or "Use the VPN" in plan) and "keys" in plan and "firewall" in plan, plan)
    page.click("[data-testid=create]")
    check("add: an empty name is refused with a sentence", "Give the device a name" in page.inner_text("#verr"), page.inner_text("#verr"))
    page.click("label.opt:has-text('Home only')")
    check("add: choosing 'Home only' changes the plan", "home only" in page.inner_text("[data-testid=plan]"), page.inner_text("[data-testid=plan]"))
    page.click("label.opt:has-text('Home and the internet')")
    three(page, "vpn-add-1" + tag) if bname == "chromium" else None
    page.fill("[data-testid=name]", dev)
    page.keyboard.press("Enter")
    page.wait_for_selector("[data-testid=qr], #verr .banner", timeout=30000)
    check("add: the device was created without an error", page.locator("#verr .banner").count() == 0, page.inner_text("#vpn")[:400])
    page.wait_for_selector("[data-testid=qr]", timeout=5000)
    page.wait_for_function("document.querySelector('[data-testid=qr]').naturalWidth > 0", timeout=15000)
    check("add: the QR code is shown", page.locator("[data-testid=qr]").count() == 1)
    made = page.inner_text("[data-testid=made]")
    check("add: says what was done (tunnel, address, firewall rules)", "address 10.99." in made and "firewall rule" in made and ("was created" in made or "Done for you" in made), made)
    if bname == "chromium":
        three(page, "vpn-add-2")

    # ---- 3. a real WireGuard client from the QR code only -----------------------------------------------------------
    src = page.eval_on_selector("[data-testid=qr]", "e => e.src")
    png = ctx.request.get(src.replace("/qr?", "/qr.png?") if "/qr?" in src else src + ".png")
    open("/tmp/qr.png", "wb").write(png.body())
    rc, conf = sh("zbarimg -q --raw -Sqrcode.enable /tmp/qr.png 2>/dev/null > /tmp/phone.conf; cat /tmp/phone.conf")
    check("the QR code decodes to a WireGuard configuration", "[Interface]" in conf and "Endpoint = 192.0.2.1:51820" in conf, conf[:200])
    page.click("[data-testid=scanned]")
    page.wait_for_selector("[data-testid=waiting]")
    check("connect: waits for the first connection and says so", "Listening for the first connection" in page.inner_text("#vpn"))
    if bname == "chromium":
        three(page, "vpn-add-3-waiting")
    rc, out = sh("vpn_phone_up /tmp/phone.conf && ip netns exec phone ping -c 3 -W 2 10.99.0.1", 60)
    check("a real WireGuard client brought up from the QR reaches the router", rc == 0, out[-300:])
    page.wait_for_selector("[data-testid=connected]", timeout=30000)
    check("connect: the page changes to Connected by itself", "Connected" in page.inner_text("[data-testid=connected]"), page.inner_text("#vpn")[:300])
    if bname == "chromium":
        three(page, "vpn-add-3-connected")
    page.click("[data-testid=done]")
    page.wait_for_selector("[data-testid=device-row]")

    # ---- 4. the list ---------------------------------------------------------------------------------------------------
    row = page.locator("[data-testid=device-row]", has_text=dev)
    check("list: the new device is there and Connected", row.count() == 1 and "Connected" in row.inner_text(), row.inner_text() if row.count() else "no row")
    lc = row.locator("[data-testid=last-contact]").inner_text()
    check("list: last contact is a real time ago", re.match(r"^\d+ (s|min) ago$", lc) is not None, lc)
    check("list: connected now says 1 of 1", page.inner_text("[data-testid=connected-now]").strip() == "1 of 1", page.inner_text("[data-testid=connected-now]"))
    check("list: address is on the VPN subnet", "10.99.0." in row.inner_text())
    # ---- figures on this page against the kernel ----
    import time as _t
    port = rsh("wg show wg0 listen-port")
    fig("server UDP port", re.search(r"UDP (\d+)", page.inner_text("#vpn")).group(1), port)
    fig("tunnel name", "wg0" if "wg0" in page.inner_text("#vpn") else "-", rsh("wg show interfaces"))
    peers = rsh("wg show wg0 peers").split()
    hs = rsh("wg show wg0 latest-handshakes").split()
    age = int(_t.time()) - int(hs[1]) if len(hs) == 2 else -1
    fresh = sum(1 for i in range(1, len(hs), 2) if int(_t.time()) - int(hs[i]) < 180 and int(hs[i]) > 0)
    fig("connected now", page.inner_text("[data-testid=connected-now]").strip(), "%d of %d" % (fresh, len(peers)))
    fig("devices listed", page.locator("[data-testid=device-row]").count(), len(peers))
    ips = rsh("wg show wg0 allowed-ips").split()
    fig("device VPN address", row.locator("td").nth(2).inner_text(), ips[1] if len(ips) > 1 else "")
    shown_s = int(re.match(r"(\d+)", lc).group(1)) * (60 if "min" in lc else 1)
    fig("last contact (seconds, within 25 s)", shown_s, age, ok=abs(shown_s - age) <= 25)
    wan = rsh("ip -4 -o addr show dev wan0")
    wan_ip = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", wan).group(1)
    fig("address phones dial", page.inner_text("[data-testid=reach-at]").strip(), wan_ip)
    tun_ip = re.search(r"inet (\S+)", rsh("ip -4 -o addr show dev wg0")).group(1)
    mtu = re.search(r"mtu (\d+)", rsh("ip -o link show dev wg0")).group(1)
    page.click("[data-testid=advanced] summary")
    adv_t = page.inner_text("[data-testid=advanced] tbody")
    fig("tunnel address (advanced)", tun_ip in adv_t, True)
    fig("tunnel MTU (advanced: default = what the kernel set)", ("default" in adv_t and mtu == "1420") or mtu in adv_t, True)
    page.click("[data-testid=advanced] summary")
    if bname == "chromium":
        three(page, "vpn-phones")
    # QR dialog
    row.locator("[data-testid=qr-btn]").click()
    page.wait_for_selector("[data-testid=qr-dialog]")
    check("QR dialog has the image and a download link", page.locator("[data-testid=qr-dialog] img.qr").count() == 1 and page.locator("[data-testid=download-config]").count() == 1)
    page.keyboard.press("Escape")
    check("Esc closes the QR dialog", page.locator("[data-testid=qr-dialog]").count() == 0)
    # edit: reach really changes
    row.locator("[data-testid=edit-btn]").click()
    page.wait_for_selector("[data-testid=edit-drawer]")
    if bname == "chromium":
        shot(page, "vpn-edit-dark")
    page.click("[data-testid=edit-drawer] label.opt:has-text('Internet only')")
    page.click("[data-testid=edit-save]")
    page.wait_for_function("document.querySelector('[data-testid=device-row]').innerText.includes('Internet only')", timeout=15000)
    rc, out = sh("ip netns exec phone ping -c 2 -W 2 192.168.50.10 >/dev/null 2>&1; echo $?")
    check("edit: 'Internet only' really blocks home for that phone", out.strip().endswith("1"), out)
    rc, out = sh("ip netns exec phone ping -c 2 -W 2 198.51.100.7 >/dev/null 2>&1; echo $?")
    check("edit: ... and the internet through home still works", out.strip().endswith("0"), out)
    # advanced: the tunnel editor, re-apply, and the peer's own fields
    page.click("[data-testid=advanced] summary")
    check("advanced: lists the tunnel with its port", "51820" in page.inner_text("[data-testid=advanced]"))
    rc, out = sh("nsenter --net=/proc/1/ns/net wg show interfaces")
    check("advanced: tunnel exists before re-apply", "wg0" in out, out)
    page.click("[data-testid=tun-apply]")
    page.wait_for_function("document.body.innerText.includes('Re-applied')", timeout=15000)
    rc, out = sh("nsenter --net=/proc/1/ns/net wg show interfaces")
    check("advanced: re-apply keeps the tunnel up", "wg0" in out, out)
    page.click("[data-testid=tun-edit]")
    page.wait_for_selector("[data-testid=tun-drawer]")
    check("advanced: tunnel editor has address, port, MTU, key", all(page.locator(i).count() == 1 for i in ("#ta", "#tp", "#tm", "#trk")))
    page.keyboard.press("Escape")
    row = page.locator("[data-testid=device-row]", has_text=dev)
    row.locator("[data-testid=edit-btn]").click()
    page.wait_for_selector("[data-testid=edit-drawer]")
    page.click("[data-testid=peer-adv] summary")
    page.fill("#eka", "30")
    page.click("[data-testid=edit-save]")
    page.wait_for_selector("[data-testid=edit-drawer]", state="detached", timeout=15000)
    rc, out = sh("nsenter --net=/proc/1/ns/net wg show wg0 persistent-keepalive")
    check("advanced: a changed keepalive reaches the real interface", "30" in out, out)
    # remove with a confirm
    row = page.locator("[data-testid=device-row]", has_text=dev)
    row.locator("[data-testid=del-btn]").click()
    page.wait_for_selector("[data-testid=confirm]")
    check("remove: asks first and says what happens", "keys stop working" in page.inner_text("[data-testid=confirm]"))
    page.click("[data-testid=confirm] .btn.danger")
    page.wait_for_selector(".empty", timeout=15000)
    check("remove: the list is empty again", page.locator("[data-testid=device-row]").count() == 0)
    rc, out = sh("ip netns exec phone ping -c 2 -W 2 10.99.0.1 >/dev/null 2>&1; echo $?")
    check("remove: the removed phone can no longer connect", out.strip().endswith("1"), out)
    sh("vpn_phone_down")

    # ---- 4b. site-to-site with a real second WireGuard router ------------------------------------------------------
    page.goto(BASE + "/vpn"); page.wait_for_selector("#vpn[data-page=phones]:not([aria-busy])")
    page.click("nav.tabs a:has-text('Site-to-site')")
    page.wait_for_selector("#vpn[data-page=sites]:not([aria-busy])")
    check("site-to-site: the empty page says what to do", "No site-to-site tunnels yet" in page.inner_text("#vpn"), page.inner_text("#vpn")[:200])
    if bname == "chromium":
        three(page, "vpn-sites-empty")
    sh("wg genkey > /tmp/site.key; wg pubkey < /tmp/site.key > /tmp/site.pub")
    spub = open("/tmp/site.pub").read().strip()
    page.click("[data-testid=add-site]")
    page.wait_for_selector("[data-testid=site-drawer]")
    page.click("[data-testid=site-save]")
    page.wait_for_function("document.querySelector('#s-err').innerText.length > 0")
    check("site-to-site: a missing name is refused with a sentence", "Give the site a name" in page.inner_text("#s-err"), page.inner_text("#s-err"))
    page.fill("#s-name", "Cabin " + bname); page.fill("#s-key", spub); page.fill("#s-nets", "192.168.7.0/24")
    if bname == "chromium":
        shot(page, "vpn-sites-add-dark")
    page.click("[data-testid=site-save]")
    page.wait_for_selector("[data-testid=site-done]", timeout=30000)
    check("site-to-site: shows what to give the other router (key, address, networks)", all(x in page.inner_text("[data-testid=site-drawer]") for x in ("Our public key", "Our address", "192.168.50.0/24")), page.inner_text("[data-testid=site-drawer]")[:300])
    page.click("[data-testid=site-done]")
    ov = ctx.request.get(BASE + "/api/v1/ui/vpn/overview").json()
    rc, out = sh("vpn_site_up /tmp/site.key %s && ip netns exec site ping -c 3 -W 2 -I 192.168.7.1 192.168.50.10" % ov["tunnels"][0]["public_key"], 60)
    check("a real second router reaches a device at home over the tunnel", rc == 0, out[-300:])
    rc, out = sh("ip netns exec home ping -c 2 -W 2 192.168.7.1", 30)
    check("a device at home reaches the other site (the route exists)", rc == 0, out[-300:])
    page.wait_for_function("document.querySelector('[data-testid=site-row]') && document.querySelector('[data-testid=site-row]').innerText.includes('Connected')", timeout=30000)
    check("site-to-site: the row says Connected", True)
    srow = page.locator("[data-testid=site-row]").inner_text()
    sips = rsh("wg show wg0 allowed-ips")
    fig("site networks", "192.168.7.0/24" in srow, "192.168.7.0/24" in sips)
    fig("our public key given to the site", ov["tunnels"][0]["public_key"], rsh("wg show wg0 public-key"))
    hs2 = rsh("wg show wg0 latest-handshakes").split()
    sage = int(_t.time()) - int(hs2[-1]) if hs2 else -1
    lastc = page.locator("[data-testid=site-row]").locator("td").nth(4).inner_text()
    ssecs = int(re.match(r"(\d+)", lastc).group(1)) * (60 if "min" in lastc else 1) if re.match(r"\d+", lastc) else -999
    fig("site last contact (seconds, within 25 s)", ssecs, sage, ok=abs(ssecs - sage) <= 25)
    fig("site address (their VPN address)", page.locator("[data-testid=site-row]").locator("td").nth(3).inner_text().strip(), sips.split()[-1] if sips.split() else "", ok=page.locator("[data-testid=site-row]").locator("td").nth(3).inner_text().strip() in sips)
    page.locator("[data-testid=site-row]").locator("[data-testid=site-edit]").click()
    page.wait_for_selector("[data-testid=site-edit-drawer]")
    page.fill("#x-nets", "192.168.7.0/24, 192.168.8.0/24")
    page.click("[data-testid=site-edit-save]")
    page.wait_for_selector("[data-testid=site-edit-drawer]", state="detached", timeout=15000)
    check("site-to-site: editing the networks reaches the real interface", "192.168.8.0/24" in rsh("wg show wg0 allowed-ips"), rsh("wg show wg0 allowed-ips"))
    if bname == "chromium":
        three(page, "vpn-sites")
    page.locator("[data-testid=site-row]").locator("[data-testid=site-del]").click()
    page.wait_for_selector("[data-testid=confirm]"); page.click("[data-testid=confirm] .btn.danger")
    page.wait_for_selector(".empty", timeout=15000)
    check("site-to-site: removed, the list is empty again", page.locator("[data-testid=site-row]").count() == 0)
    sh("vpn_site_down")

    # ---- 4b2. IPsec (IKEv2, shared secret) site-to-site: the job OPNsense was measured on -----------------------------
    page.goto(BASE + "/vpn/sites"); page.wait_for_selector("#vpn[data-page=sites]:not([aria-busy])")
    check("IPsec: strongSwan is present here, so no install offer is shown", page.locator("[data-testid=ipsec-install]").count() == 0)
    page.click("[data-testid=add-site]"); page.wait_for_selector("[data-testid=site-drawer]")
    page.click("[data-testid=type-ipsec]")
    page.fill("#s-name", "Office" + tag.replace("-", "")); page.fill("#s-remote", "203.0.113.10"); page.fill("#s-rts", "192.168.60.0/24")
    check("IPsec: our networks are filled in from this router", "192.168.50.0/24" in page.input_value("#s-lts"), page.input_value("#s-lts"))
    lan_net = re.search(r"inet (\d+\.\d+\.\d+)\.\d+/(\d+)", rsh("ip -4 -o addr show dev lan0"))
    fig("IPsec: our network offered in the form", page.input_value("#s-lts").strip(), lan_net.group(1) + ".0/" + lan_net.group(2))
    page.click("[data-testid=site-save]")
    page.wait_for_selector("[data-testid=site-done], #s-err .banner", timeout=60000)
    check("IPsec: the tunnel is added and a shared secret is shown once", page.locator("[data-testid=psk]").count() == 1, page.inner_text("[data-testid=site-drawer]")[:300])
    page.click("[data-testid=site-done]")
    rc, out = sh("swanctl --list-conns 2>&1", 30)
    check("IPsec: the connection is loaded into strongSwan (swanctl --list-conns)", "Office" in out and "203.0.113.10" in out, out[-300:])
    irow = page.locator("[data-testid=site-row]").inner_text()
    fig("IPsec remote address", "203.0.113.10" in irow, "203.0.113.10" in out)
    fig("IPsec remote network", "192.168.60.0/24" in irow, "192.168.60.0/24" in out)
    fig("IPsec local network loaded into strongSwan", "192.168.50.0/24" in out, True)
    page.locator("[data-testid=site-row]").locator("[data-testid=site-edit]").click()
    page.wait_for_selector("[data-testid=site-edit-drawer]")
    page.fill("#x-nets", "192.168.61.0/24")
    page.click("[data-testid=site-edit-save]")
    page.wait_for_selector("[data-testid=site-edit-drawer]", state="detached", timeout=30000)
    rc, out2 = sh("swanctl --list-conns 2>&1", 30)
    check("IPsec: editing their network reaches strongSwan", "192.168.61.0/24" in out2, out2[-300:])
    if bname == "chromium":
        three(page, "vpn-sites-ipsec")
    page.locator("[data-testid=site-row]").locator("[data-testid=site-del]").click()
    page.wait_for_selector("[data-testid=confirm]"); page.click("[data-testid=confirm] .btn.danger")
    page.wait_for_selector(".empty", timeout=15000)

    # ---- 4c. other clients and relay --------------------------------------------------------------------------------
    page.goto(BASE + "/vpn"); page.wait_for_selector("#vpn[data-page=phones]:not([aria-busy])")
    page.click("nav.tabs a:has-text('Other clients')")
    page.wait_for_selector("#vpn[data-page=other]:not([aria-busy]) [data-testid=card-rw]", timeout=20000)
    body = page.inner_text("#vpn")
    check("other clients: IPsec road warrior, OpenVPN and L2TP each have a card", all(page.locator(f"[data-testid=card-{k}]").count() == 1 for k in ("rw", "openvpn", "l2tp")), body[:300])
    if bname == "chromium":
        three(page, "vpn-other")
    page.click("[data-testid=add-rw]")
    page.wait_for_selector("[data-testid=dialog]")
    page.fill("#p-name", "Laptops-" + bname); page.fill("#p-server", "vpn.example.org")
    page.click("[data-testid=d-save]")
    page.wait_for_selector(".toast, #d-err .banner", timeout=30000)
    msg = page.inner_text(".toast") if page.locator(".toast").count() else page.inner_text("#d-err")
    print("   road warrior says:", msg[:200], flush=True)
    check("road warrior: adding a profile answers in a sentence (done, or what is wrong and what to do)", len(msg) > 10 and "{" not in msg, msg)
    page.keyboard.press("Escape")
    page.goto(BASE + "/vpn/other"); page.wait_for_selector("[data-testid=card-openvpn]")
    page.click("[data-testid=add-openvpn]")
    page.wait_for_selector("[data-testid=dialog]")
    page.fill("#f-name", "laptop-" + bname)
    page.click("[data-testid=d-save]")
    page.wait_for_selector(".toast, #d-err .banner", timeout=30000)
    msg = page.inner_text(".toast") if page.locator(".toast").count() else page.inner_text("#d-err")
    print("   openvpn says:", msg[:200], flush=True)
    check("openvpn: adding a client answers in a sentence", len(msg) > 5 and "{" not in msg, msg)
    page.keyboard.press("Escape")
    page.goto(BASE + "/vpn/relay"); page.wait_for_selector("#vpn[data-page=relay]:not([aria-busy]) [data-testid=r-if]", timeout=20000)
    check("relay: says whether this router needs one", "does not need a relay" in page.inner_text("#vpn") or "no public internet address" in page.inner_text("#vpn"), page.inner_text("#vpn")[:200])
    page.select_option("[data-testid=r-if]", "wg0"); page.fill("[data-testid=r-pub]", "203.0.113.99"); page.fill("[data-testid=r-fw]", "udp/51820")
    if bname == "chromium":
        three(page, "vpn-relay")
    page.click("[data-testid=r-save]")
    page.wait_for_selector(".toast", timeout=15000)
    page.goto(BASE + "/vpn/relay"); page.wait_for_selector("[data-testid=r-pub]")
    check("relay: the saved settings are read back from the router", page.input_value("[data-testid=r-pub]") == "203.0.113.99" and page.input_value("[data-testid=r-fw]") == "udp/51820")
    check("relay: the host configuration can be downloaded", page.locator("[data-testid=r-host]").count() == 1)
    page.goto(BASE + "/svc/l2tp"); page.wait_for_function("location.pathname === '/vpn/other'")
    check("old address /svc/l2tp lands on Other clients", "/vpn/other" in page.url, page.url)

    # ---- 5. widths, themes, keyboard, search -------------------------------------------------------------------------
    for w, h in [(390, 844), (1366, 768), (1440, 900), (1920, 1080)]:
        page.set_viewport_size({"width": w, "height": h})
        for t in ("dark", "light"):
            theme(page, t)
            for path, mount in (("/vpn", "phones"), ("/vpn/add", "add"), ("/vpn/sites", "sites"), ("/vpn/other", "other"), ("/vpn/relay", "relay")):
                page.goto(BASE + path); page.wait_for_selector(f"#vpn[data-page={mount}]:not([aria-busy])", timeout=15000)
                check(f"{bname} {path} {t} at {w}: no horizontal scroll", overflow(page) <= 1, overflow(page))
    page.set_viewport_size({"width": 1440, "height": 900})
    page.goto(BASE + "/vpn"); page.wait_for_selector("#vpn[data-page=phones]:not([aria-busy])")
    page.keyboard.press("Control+k"); page.wait_for_selector("#pk-palq")
    page.fill("#pk-palq", "wireguard"); page.wait_for_selector(".pr")
    check("search 'wireguard' finds the VPN page by name", "Phones & laptops" in page.inner_text("#pk-pall"), page.inner_text("#pk-pall"))
    page.fill("#pk-palq", "add a phone"); page.wait_for_selector(".pr")
    check("search finds the action 'Add a phone'", "Add a phone" in page.inner_text("#pk-pall"))
    page.keyboard.press("Enter"); page.wait_for_url("**/vpn/add")
    check("Enter on the action opens the add page", page.url.endswith("/vpn/add"), page.url)
    page.wait_for_selector("[data-testid=name]")
    page.keyboard.type("Keyboard phone"); page.keyboard.press("Tab")
    check("keyboard: Tab leaves the name field for the choices", page.evaluate("document.activeElement.name") == "va", page.evaluate("document.activeElement.outerHTML")[:100])
    page.goto(BASE + "/vpn"); page.wait_for_selector("#vpn[data-page=phones]:not([aria-busy])")
    page.keyboard.press("g"); page.keyboard.press("o"); page.wait_for_url(BASE + "/")
    page.keyboard.press("g"); page.keyboard.press("v"); page.wait_for_url("**/vpn")
    check("keyboard: g then v goes to the VPN page", page.url.endswith("/vpn"), page.url)
    check(f"{bname}: no console or script errors", not errors, errors[:5])
    b.close()


def main():
    with sync_playwright() as pw:
        for n in BROWSERS:
            print("== " + n, flush=True)
            run(pw, n)
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        json.dump(FIGS, open(os.path.join(SHOTS, "figures.json"), "w"), indent=1)
    print("\n%d failure(s)" % len(failures) if failures else "\nall checks passed")
    sys.exit(1 if failures else 0)


main()
