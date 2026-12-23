#!/usr/bin/env python3
"""Measure the Network jobs of the product comparison (T08 T09 T10 T13 T14 T28) in the redesigned UI on a real install, same
method as the comparison: clicks counted from the page of the section (navigation excluded), fields typed, wall-clock seconds,
and the effect read back from the system through the API. Prints one JSON object. Usage as ui2-net-e2e.py (one browser)."""
import json
import os
import time

from playwright.sync_api import sync_playwright

BASE = os.environ.get("BASE_URL", "https://localhost:8443").rstrip("/")
USER = os.environ["E2E_USER"]
PASSWORD = os.environ["E2E_PASSWORD"]
SHOTS = os.environ.get("E2E_SHOTS", "")


class Job:
    def __init__(self, page, jid):
        self.page, self.id, self.clicks, self.fields, self.t0 = page, jid, 0, 0, time.time()
        self.pages = {page.url.split("#")[0]}

    def click(self, sel):
        self.clicks += 1
        self.page.click(sel)

    def fill(self, sel, val):
        self.fields += 1
        self.page.fill(sel, val)

    def done(self, effect):
        self.pages.add(self.page.url.split("#")[0])
        return {"id": self.id, "clicks": self.clicks, "fields": self.fields, "pages": len(self.pages), "seconds": round(time.time() - self.t0, 1), "effect_verified": bool(effect[0]), "effect": effect[1]}


def api(page, method, path, body=None):
    r = page.request.fetch(BASE + path, method=method, data=json.dumps(body) if body is not None else None, headers={"Content-Type": "application/json"})
    try:
        return r.status, r.json()
    except Exception:
        return r.status, None


def main():
    out = []
    with sync_playwright() as pw:
        b = pw.chromium.launch()
        page = b.new_context(ignore_https_errors=True, viewport={"width": 1440, "height": 900}).new_page()
        page.goto(BASE + "/?ui=2"); page.wait_for_selector("#loginform")
        page.fill("#u", USER); page.fill("#p", PASSWORD); page.click("#go"); page.wait_for_selector("[data-testid=overview]", timeout=30000)
        # set-up, not measured: the port the router reaches the internet through
        page.goto(BASE + "/interfaces?ui=2"); page.wait_for_selector("[data-testid=if-row][data-name=eth0] [data-edit=eth0]")
        page.click("[data-testid=if-row][data-name=eth0] [data-edit=eth0]"); page.wait_for_selector("[data-testid=if-save-drawer]")
        page.select_option("[data-testid=if-role]", "wan"); page.click("[data-testid=if-save]")
        try:
            page.wait_for_selector("[data-testid=confirm]", timeout=5000); page.click("[data-testid=confirm] [data-yes]")
        except Exception:
            pass
        page.wait_for_selector("[data-testid=wan-row][data-name=eth0]", timeout=20000)

        # T08 VLAN with its own DHCP and rules
        page.goto(BASE + "/interfaces?ui=2"); page.wait_for_selector("[data-testid=add-network]")
        j = Job(page, "T08")
        j.click("[data-testid=add-network]"); page.wait_for_selector("[data-testid=nn-save-drawer]")
        j.fill("[data-testid=nn-name]", "Office"); j.fill("[data-testid=nn-cidr]", "192.168.10.1/24")
        j.click("[data-testid=nn-save]"); page.wait_for_selector("[data-testid=net-row][data-name='eth0.10']", timeout=60000)
        _, ifs = api(page, "GET", "/api/interfaces"); _, dh = api(page, "GET", "/api/dhcp"); _, fw = api(page, "GET", "/api/firewall/rules")
        rules = fw if isinstance(fw, list) else (fw or {}).get("rules", [])
        dev = [d for d in ifs["devices"] if d["name"] == "eth0.10"]
        eff = (bool(dev) and dev[0].get("up") is not False and any(p["interface"] == "eth0.10" for p in dh["pools"]) and any(r.get("interface") == "eth0.10" and str(r.get("chain", "input")) == "input" for r in rules) and any(str(r.get("chain")) == "forward" for r in rules),
               {"vlan_up": bool(dev), "pool": any(p["interface"] == "eth0.10" for p in dh["pools"]), "rules": len(rules)})
        out.append(j.done(eff))

        # T09 static lease from the lease list
        page.goto(BASE + "/dhcp?ui=2"); page.wait_for_selector("[data-testid=lease-row]", timeout=20000)
        j = Job(page, "T09")
        j.click("[data-testid=make-fixed]"); page.wait_for_selector("[data-testid=fx-save-drawer]")
        j.click("[data-testid=fx-save]"); page.wait_for_selector("[data-testid=fixed-row]", timeout=20000)
        _, dh = api(page, "GET", "/api/dhcp")
        out.append(j.done((any(m["mac"] == "aa:bb:cc:00:11:22" for p in dh["pools"] for m in p["static_mappings"]), "mapping stored in the pool of the network")))

        # T10 DNS override and block list
        page.goto(BASE + "/dns?ui=2"); page.wait_for_selector("[data-testid=catalog-row]")
        j = Job(page, "T10")
        j.click("[data-testid=subscribe] >> nth=0"); page.wait_for_selector("[data-testid=list-row]", timeout=30000)
        j.click("#net .tabs a:has-text('Local names')"); page.wait_for_selector("[data-testid=add-host]")
        j.click("[data-testid=add-host]"); page.wait_for_selector("[data-testid=host-save-drawer]")
        j.fill("[data-testid=host-name]", "nas"); j.fill("[data-testid=host-domain]", "lab.example"); j.fill("[data-testid=host-addr]", "192.168.10.20")
        j.click("[data-testid=host-save]"); page.wait_for_selector("[data-testid=host-row]", timeout=30000)
        _, dd = api(page, "GET", "/api/dns"); _, dl = api(page, "GET", "/api/dns-filter")
        out.append(j.done((any(h["hostname"] == "nas" for h in dd["hosts"]), "override stored; block list subscribed: " + json.dumps(dl)[:80])))

        # T13 dual WAN failover
        page.goto(BASE + "/network?ui=2"); page.wait_for_selector("[data-testid=add-link]")
        j = Job(page, "T13")
        for nm in ("WAN_A", "WAN_B"):
            j.click("[data-testid=add-link]"); page.wait_for_selector("[data-testid=lk-save-drawer]")
            j.fill("[data-testid=lk-name]", nm); j.click("[data-testid=lk-save]"); page.wait_for_selector(f"[data-testid=link-row][data-name={nm}]", timeout=30000)
        j.click("[data-testid=setup-failover]"); page.wait_for_selector("[data-testid=fo-save-drawer]")
        j.click("[data-testid=fo-save]"); page.wait_for_selector("[data-testid=group-row]", timeout=30000)
        _, rt = api(page, "GET", "/api/routing")
        out.append(j.done((any(len(g.get("members", [])) == 2 for g in rt.get("groups", [])), "group with two members; gateways: " + ", ".join(g["name"] + "=" + str(g.get("state")) for g in rt.get("gateways", [])))))

        # T14 traffic shaping 50 / 10 Mbit
        page.goto(BASE + "/qos?ui=2"); page.wait_for_selector("[data-testid=qos-down]")
        j = Job(page, "T14")
        j.fill("[data-testid=qos-down]", "50"); j.fill("[data-testid=qos-up]", "10")
        j.click("[data-testid=qos-apply]"); page.wait_for_selector("[data-testid=shaper-row]", timeout=30000)
        _, q = api(page, "GET", "/api/qos")
        rates = sorted(set(s["rate_kbit"] for s in q["shapers"]))
        out.append(j.done((rates == [10000, 50000], {"rates_kbit": rates, "ports": [s["interface"] for s in q["shapers"]], "in_kernel": [[s.get("dev"), s.get("kernel"), s.get("active")] for s in (q.get("status") or {}).get("shapers", [])]})))

        # T28 change the address of the port you are connected through: refused with the reason, then confirmed
        page.goto(BASE + "/interfaces?ui=2"); page.wait_for_selector("[data-testid=if-row][data-name=eth0] [data-edit=eth0], [data-testid=wan-row][data-name=eth0] [data-edit=eth0]")
        j = Job(page, "T28")
        j.click("[data-testid=wan-row][data-name=eth0] [data-edit=eth0]"); page.wait_for_selector("[data-testid=if-save-drawer]")
        page.select_option("[data-testid=if-mode]", "static")
        j.fill("textarea[name=ipv4]", "172.17.0.99/16")
        j.click("[data-testid=if-save]")
        asked = False
        try:
            page.wait_for_selector("[data-testid=confirm]", timeout=8000); asked = "cut your connection" in page.inner_text("[data-testid=confirm]").lower()
            txt = page.inner_text("[data-testid=confirm]")[:200]
            page.keyboard.press("Escape")
        except Exception:
            txt = page.inner_text("[data-err]")[:200] if page.locator("[data-err]").count() else ""
        out.append(j.done((asked, "lockout question shown: " + txt)))
        if SHOTS:  # every page of the section, dark and light at 1440 and on a phone, with the state the jobs just made
            os.makedirs(SHOTS, exist_ok=True)
            pages = [("interfaces", "/interfaces"), ("dhcp", "/dhcp"), ("dns", "/dns"), ("gateways", "/network"), ("routing", "/routing"), ("qos", "/qos"), ("ntp", "/ntp"), ("wifi", "/wifi"), ("services", "/svc/mdns"), ("guest", "/svc/guest"), ("revproxy", "/svc/revproxy"), ("kea-ddns", "/svc/kea-ddns")]
            for theme, w, h, suf in [("dark", 1440, 900, "dark"), ("light", 1440, 900, "light"), ("dark", 390, 844, "phone")]:
                ctx = b.new_context(ignore_https_errors=True, viewport={"width": w, "height": h}); pg = ctx.new_page()
                pg.goto(BASE + "/?ui=2"); pg.wait_for_selector("#loginform"); pg.fill("#u", USER); pg.fill("#p", PASSWORD); pg.click("#go"); pg.wait_for_selector("[data-testid=overview]", timeout=30000)
                for name, path in pages:
                    pg.evaluate("t => { localStorage.setItem('pk-theme', t); document.documentElement.dataset.theme = t; }", theme)
                    pg.goto(BASE + path + "?ui=2"); pg.wait_for_selector("#net"); pg.wait_for_function("document.querySelector('#net').getAttribute('aria-busy') !== 'true'", timeout=20000); pg.wait_for_timeout(700)
                    pg.evaluate("t => { document.documentElement.dataset.theme = t; }", theme); pg.wait_for_timeout(150)
                    pg.screenshot(path=os.path.join(SHOTS, f"net-{name}-{suf}.png"))
                ctx.close()
        b.close()
    print("MEASURE " + json.dumps(out), flush=True)
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        open(os.path.join(SHOTS, "measure.json"), "w").write(json.dumps(out, indent=1))


main()
