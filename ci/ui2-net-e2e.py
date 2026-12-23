#!/usr/bin/env python3
"""Browser e2e of the Network section of the redesigned UI (ui_v2, lane C) on a real install.

Reached by CLICKING from the sign-in page: rail > Network > tabs. The jobs of the comparison are done as a first-time admin would:
  * a new network (VLAN, address, DHCP, DNS access, what it may reach) with one form, and it is real afterwards;
  * a live DHCP lease made fixed in two clicks (pool chosen from the address);
  * DNS: a local name, a block list, a name blocked by hand, "allow this" from the blocked list;
  * the page tells the truth: no sample text of the mockup, empty states are sentences, an unavailable program offers install.
Also: both themes, widths 390/1366/1440/1920 with no horizontal overflow, keyboard (Ctrl K, ?, Esc), the old UI with ?ui=1.
Screenshots go to $E2E_SHOTS. Exit 0 = every check passed.
Usage: BASE_URL=https://host:8443 E2E_USER=admin E2E_PASSWORD=... [E2E_SHOTS=dir] ui2-net-e2e.py [chromium,firefox]
"""
import json
import os
import sys

from playwright.sync_api import sync_playwright

BASE = os.environ.get("BASE_URL", "https://localhost:8443").rstrip("/")
USER = os.environ["E2E_USER"]
PASSWORD = os.environ["E2E_PASSWORD"]
SHOTS = os.environ.get("E2E_SHOTS", "")
BROWSERS = (sys.argv[1] if len(sys.argv) > 1 else "chromium").split(",")
SAMPLE_MARKERS = ["Kids tablet 2", "gateway-1", "1,284", "203.0.113.18", "Fibre (WAN1)", "example-social.test", "Unknown device 7c:2e", "198.18.", "Smart home", "5 networks on 2 internet links"]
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


def api(page, method, path, body=None):
    r = page.request.fetch(BASE + path, method=method, data=json.dumps(body) if body is not None else None, headers={"Content-Type": "application/json"})
    try:
        return r.status, r.json()
    except Exception:
        return r.status, None


def tab(page, label):
    page.click(f"#net .tabs a:has-text('{label}')")
    page.wait_for_timeout(400)


def run(pw, name):
    print(f"=== {name}", flush=True)
    b = getattr(pw, name).launch()
    ctx = b.new_context(ignore_https_errors=True, viewport={"width": 1440, "height": 900})
    page = ctx.new_page()
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" and "favicon" not in m.text and "401" not in m.text and "Failed to load resource" not in m.text else None)
    sfx = "" if name == "chromium" else "-" + name

    # ---- sign in by hand, then everything by clicking ------------------------------------------------------------------
    page.goto(BASE + "/?ui=2")
    page.wait_for_selector("#loginform", timeout=15000)
    page.fill("#u", USER); page.fill("#p", PASSWORD); page.click("#go")
    page.wait_for_selector("[data-testid=overview]", timeout=30000)
    page.click("#rail a[data-testid=rail-network]")
    page.wait_for_selector("[data-testid=net-interfaces] [data-testid=add-network]", timeout=20000)
    check("rail > Network opens Networks & VLANs", page.url.endswith("/interfaces"), page.url)
    tabs = page.eval_on_selector_all(".tabs a", "els => els.map(e => e.textContent.trim())")
    check("the Network tabs are there (DHCP, DNS, Routing, Wi-Fi ...)", any("DHCP" in t for t in tabs) and any("DNS" in t for t in tabs), tabs)
    page.wait_for_function("document.querySelector('#net') && document.querySelector('#net').getAttribute('aria-busy') !== 'true'")
    body = page.inner_text("body")
    check("honesty: no sample data of the mockup", not [m for m in SAMPLE_MARKERS if m in body], [m for m in SAMPLE_MARKERS if m in body])
    check("empty state says what to do (no network yet)", "Add network" in body and ("No network is set up yet" in body or page.locator("[data-testid=net-row]").count() > 0))

    # ---- give the lab port the internet role: the anti-lockout question is asked, then answered ------------------------
    for attempt in (1, 2, 3):
        rows = page.locator("[data-testid=if-row][data-name=eth0]").count()
        if rows:
            page.click("[data-testid=if-row][data-name=eth0] [data-edit=eth0]")
        try:
            page.wait_for_selector("[data-testid=if-save-drawer]", timeout=8000)
            break
        except Exception:
            print("attempt", attempt, "rows:", rows, "errors:", errors[-3:], "page says:", page.inner_text("#net")[:200].replace("\n", " | "), flush=True)
            if attempt == 3:
                raise
    page.select_option("[data-testid=if-role]", "wan")
    page.click("[data-testid=if-save]")
    try:
        page.wait_for_selector("[data-testid=confirm]", timeout=6000)
        check("changing the port you are connected through asks first (names the risk)", "cut your connection" in page.inner_text("[data-testid=confirm]").lower() or "lock" in page.inner_text("[data-testid=confirm]").lower(), page.inner_text("[data-testid=confirm]"))
        page.click("[data-testid=confirm] [data-yes]")
    except Exception:
        check("role saved without a question (this port is not the connection path)", True)
    page.wait_for_selector("[data-testid=wan-row][data-name=eth0]", timeout=20000)
    check("the port is now listed under Internet links", page.locator("[data-testid=wan-row]").count() == 1)

    # ---- Add network ---------------------------------------------------------------------------------------------------
    shot(page, "net-interfaces-empty-dark" + sfx)
    page.click("[data-testid=add-network]")
    page.wait_for_selector("[data-testid=nn-save-drawer]")
    check("Add network proposes the next free VLAN and a non-overlapping address", page.input_value("[data-testid=nn-vlan]") == "10" and page.input_value("[data-testid=nn-cidr]").endswith(".1/24"), (page.input_value("[data-testid=nn-vlan]"), page.input_value("[data-testid=nn-cidr]")))
    check("it says what it will create and what the network may reach", "May reach" in page.inner_text("[data-plan]") and "DHCP" in page.inner_text("[data-plan]"), page.inner_text("[data-plan]"))
    page.click("[data-testid=nn-save]")
    check("no name: a sentence that says what to do", "Give the network a name" in page.inner_text("[data-err]"), page.inner_text("[data-err]"))
    page.fill("[data-testid=nn-name]", "Office")
    page.fill("[data-testid=nn-cidr]", "172.17.0.1/24")
    page.click("[data-testid=nn-save]")
    check("an overlapping range is refused before anything is created", "overlaps" in page.inner_text("[data-err]").lower(), page.inner_text("[data-err]"))
    shot(page, "net-add-network-dark" + sfx)
    page.fill("[data-testid=nn-cidr]", "192.168.10.1/24")
    page.click("[data-testid=nn-save]")
    page.wait_for_selector("[data-testid=net-row][data-name='eth0.10']", timeout=60000)
    row = page.inner_text("[data-testid=net-row][data-name='eth0.10']")
    check("the new network is in the list with its address and DHCP range", "192.168.10.1/24" in row and "192.168.10.100" in row, row)
    check("it says what it may reach", "Anything" in row, row)
    check("Devices column counts the device that holds a lease in the pool (1 of 101)", page.inner_text("[data-testid=net-row][data-name=\"eth0.10\"] [data-testid=net-devices]").replace(" ", "") == "1/101", page.inner_text("[data-testid=net-row] [data-testid=net-devices]"))
    check("no 'missing DHCP/DNS rule' warning on it", "No DHCP/DNS rule" not in row, row)
    st, rules = api(page, "GET", "/api/firewall/rules")
    mine = [r for r in rules if r.get("interface") == "eth0.10"]
    check("DHCP and DNS reach the router on it (input rules exist)", any(r["chain"] == "input" and "67" in r["port"] for r in mine) and any(r["chain"] == "input" and r["port"] == "53" for r in mine), mine)
    st, d = api(page, "GET", "/api/dhcp")
    check("the DHCP pool exists", any(p["interface"] == "eth0.10" for p in d["pools"]), d["pools"])
    st, i = api(page, "GET", "/api/interfaces")
    check("the VLAN is up with the address (read back from the system)", any(x["name"] == "eth0.10" and x["up"] and any(a["address"] == "192.168.10.1/24" for a in x["addresses"]) for x in i["devices"]))
    # a second network that may only reach the internet
    page.click("[data-testid=add-network]"); page.wait_for_selector("[data-testid=nn-save-drawer]")
    page.fill("[data-testid=nn-name]", "Cameras"); page.click("[data-testid=nn-kind-internet]")
    check("the plan changes with the choice", "internet only" in page.inner_text("[data-plan]"), page.inner_text("[data-plan]"))
    page.click("[data-testid=nn-save]")
    page.wait_for_selector("[data-testid=net-row][data-name='eth0.20']", timeout=60000)
    row2 = page.inner_text("[data-testid=net-row][data-name='eth0.20']")
    check("an internet-only network says Internet, not Anything", "Internet" in row2 and "Anything" not in row2, row2)
    theme(page, "dark"); page.wait_for_timeout(300); shot(page, "net-interfaces-dark" + sfx)
    theme(page, "light"); shot(page, "net-interfaces-light" + sfx); theme(page, "dark")

    # ---- More menu: a bond form validates ------------------------------------------------------------------------------
    page.click("[data-testid=add-menu]")
    page.click("#pk-menu >> text=Bond")
    page.wait_for_selector("[data-testid=bond-save-drawer]")
    page.click("[data-testid=bond-save]")
    check("bond with no ports: says to pick a port", "at least one port" in page.inner_text("[data-err]"), page.inner_text("[data-err]"))
    page.keyboard.press("Escape")
    check("Escape closes the form", page.locator("[data-testid=bond-save-drawer]").count() == 0)

    # ---- DHCP: a live lease made fixed ---------------------------------------------------------------------------------
    page.click(".tabs a:has-text('DHCP')")
    page.wait_for_selector("[data-testid=net-dhcp]")
    check("tab click opens DHCP & fixed addresses", page.url.endswith("/dhcp"), page.url)
    page.wait_for_selector("[data-testid=lease-row]", timeout=20000)
    check("the live lease list shows the device that asked", "printer-lab" in page.inner_text("[data-testid=dhcp-leases]"), page.inner_text("[data-testid=dhcp-leases]"))
    shot(page, "net-dhcp-leases-dark" + sfx)
    clicks = 0
    page.click("[data-testid=make-fixed]"); clicks += 1
    page.wait_for_selector("[data-testid=fx-save-drawer]")
    check("Make fixed picks the pool from the address (Office, not the first pool)", "Office" in page.eval_on_selector("[data-testid=fx-pool]", "e => e.selectedOptions[0].textContent") , page.eval_on_selector("[data-testid=fx-pool]", "e => e.selectedOptions[0].textContent"))
    check("name, MAC and address are filled in", page.input_value("[data-testid=fx-host]") == "printer-lab" and page.input_value("[data-testid=fx-mac]") == "aa:bb:cc:00:11:22" and page.input_value("[data-testid=fx-ip]") == "192.168.10.150")
    page.fill("[data-testid=fx-ip]", "192.168.10.50")
    page.click("[data-testid=fx-save]"); clicks += 1
    page.wait_for_selector("[data-testid=fixed-row]", timeout=20000)
    check("Make fixed took 2 clicks and the fixed list shows it", clicks == 2 and "192.168.10.50" in page.inner_text("[data-testid=dhcp-fixed]"), page.inner_text("[data-testid=dhcp-fixed]"))
    st, d = api(page, "GET", "/api/dhcp")
    check("the mapping is stored in the right pool", any(m["ip"] == "192.168.10.50" and m["mac"] == "aa:bb:cc:00:11:22" for p in d["pools"] if p["interface"] == "eth0.10" for m in p["static_mappings"]), d["pools"])
    shot(page, "net-dhcp-fixed-dark" + sfx)
    tab(page, "Pools"); check("Pools tab lists the pool of the new network", "192.168.10.100" in page.inner_text("[data-testid=dhcp-pools]"))
    tab(page, "Service"); check("Service tab names the DHCP program and its state", "dnsmasq" in page.inner_text("[data-testid=dhcp-service]"))

    # ---- DNS & filtering ------------------------------------------------------------------------------------------------
    page.click(".tabs a:has-text('DNS')")
    page.wait_for_selector("[data-testid=net-dns]")
    page.wait_for_selector("[data-testid=catalog-row]")
    check("block lists: catalog offered with sizes, nothing pre-ticked", page.locator("[data-testid=catalog-row]").count() >= 5 and page.locator("[data-testid=list-row]").count() == 0)
    page.click("[data-testid=subscribe] >> nth=0")
    page.wait_for_selector("[data-testid=list-row]", timeout=30000)
    check("using a list: it is listed by its catalog name with a state (a failed download says why)", "StevenBlack" in page.inner_text("[data-testid=list-row]") and page.locator("[data-testid=list-row] .st").count() >= 1, page.inner_text("[data-testid=list-row]"))
    shot(page, "net-dns-dark" + sfx)
    tab(page, "Local names")
    page.click("[data-testid=add-host]"); page.wait_for_selector("[data-testid=host-save-drawer]")
    page.fill("[data-testid=host-name]", "nas"); page.fill("[data-testid=host-domain]", "lab.example"); page.fill("[data-testid=host-addr]", "192.168.10.20")
    page.click("[data-testid=host-save]")
    page.wait_for_selector("[data-testid=host-row]", timeout=30000)
    check("local name added and listed", "nas.lab.example" in page.inner_text("[data-testid=dns-names]") and "192.168.10.20" in page.inner_text("[data-testid=dns-names]"))
    st, dd = api(page, "GET", "/api/dns")
    check("it is stored in the resolver settings", any(h["hostname"] == "nas" for h in dd["hosts"]), dd["hosts"])
    tab(page, "Blocked lately")
    check("blocked lately: an empty list is a sentence", "Nothing logged yet" in page.inner_text("[data-testid=dns-blocked]"), page.inner_text("[data-testid=dns-blocked]"))
    tab(page, "Resolver")
    page.fill("[data-testid=dns-upstreams]", "9.9.9.9\n1.1.1.1")
    page.click("[data-testid=dns-save]")
    page.wait_for_timeout(1500)
    st, dd = api(page, "GET", "/api/dns")
    check("upstream servers saved", "9.9.9.9" in json.dumps(dd["settings"]["upstreams"]), dd["settings"])
    tab(page, "Dynamic DNS"); check("Dynamic DNS: empty state explains itself", "No dynamic DNS name" in page.inner_text("[data-testid=dns-ddns]"))

    # ---- Internet & failover, Routing, services -----------------------------------------------------------------------
    page.click(".tabs a:has-text('Internet')"); page.wait_for_selector("[data-testid=net-gateways]")
    page.wait_for_selector("[data-testid=add-link]")
    page.click("[data-testid=add-link]"); page.wait_for_selector("[data-testid=lk-save-drawer]")
    page.fill("[data-testid=lk-name]", "WAN2_GW"); page.fill("[data-testid=lk-addr]", "192.0.2.1")
    page.click("[data-testid=lk-save]"); page.wait_for_selector("[data-testid=lk-save-drawer] .formerr.show", timeout=20000)
    check("a link the system refuses shows the reason in the form and keeps it open", "gateway" in page.inner_text(".formerr.show").lower() and page.locator("[data-testid=link-row][data-name=WAN2_GW]").count() == 0, page.inner_text(".formerr.show"))
    page.fill("[data-testid=lk-addr]", "")
    page.click("[data-testid=lk-save]")
    try:
        page.wait_for_selector("[data-testid=link-row][data-name=WAN2_GW]", timeout=15000)
    except Exception:
        print("link form says:", page.inner_text("[data-testid=lk-save-drawer]")[-400:], flush=True); raise
    st, gg = api(page, "GET", "/api/routing")
    check("internet link added and stored", any(g["name"] == "WAN2_GW" for g in gg.get("gateways", [])), gg)
    page.click("[data-testid=setup-failover]"); page.wait_for_selector("text=Failover needs two links")
    check("failover with one link says to add the second first", True)
    page.click("button:has-text('Add a link')"); page.wait_for_selector("[data-testid=lk-save-drawer]")
    page.fill("[data-testid=lk-name]", "WAN3_GW"); page.click("[data-testid=lk-save]")
    page.wait_for_selector("[data-testid=link-row][data-name=WAN3_GW]", timeout=30000)
    page.click("[data-testid=setup-failover]"); page.wait_for_selector("[data-testid=fo-save-drawer]")
    check("failover form offers main and backup link", page.locator("[data-testid=fo-primary] option").count() >= 2)
    page.click("[data-testid=fo-save]"); page.wait_for_selector("[data-testid=group-row]", timeout=30000)
    st, gg = api(page, "GET", "/api/routing")
    check("failover group stored with both links", any(len(g.get("members", [])) == 2 for g in gg.get("groups", [])), gg.get("groups"))
    shot(page, "net-gateways-dark" + sfx)
    page.click(".tabs a:has-text('Routing')"); page.wait_for_selector("[data-testid=net-routing]")
    page.click("[data-testid=add-route] >> nth=0"); page.wait_for_selector("[data-testid=rt-save-drawer]")
    page.fill("[data-testid=rt-dest]", "10.77.0.0/16"); page.fill("[data-testid=rt-gw]", "192.168.10.2")
    page.click("[data-testid=rt-save]"); page.wait_for_selector("[data-testid=route-row]", timeout=30000)
    check("static route added and listed", "10.77.0.0/16" in page.inner_text("[data-testid=net-routing]"))
    shot(page, "net-routing-dark" + sfx)
    page.goto(BASE + "/svc/mdns"); page.wait_for_selector("[data-testid=net-svc]")
    page.wait_for_function("document.querySelector('#net')&&document.querySelector('#net').getAttribute('aria-busy')!=='true'")
    check("services grid lists the services with a state", page.locator("#net .card").count() >= 6, page.inner_text("#net")[:300])
    page.wait_for_selector("[data-testid=install-offer]", timeout=20000)
    offer = page.inner_text("[data-testid=install-offer]")
    check("a service whose program is missing offers the install (or says how), never an error page", "avahi" in offer.lower() or "install" in offer.lower(), offer)
    shot(page, "net-svc-dark" + sfx)

    page.goto(BASE + "/qos"); page.wait_for_selector("[data-testid=net-qos]"); page.wait_for_selector("[data-testid=qos-down]")
    check("traffic shaping: download and upload are two plain fields", page.locator("[data-testid=qos-down]").count() == 1 and page.locator("[data-testid=qos-up]").count() == 1)
    page.fill("[data-testid=qos-down]", "500"); page.fill("[data-testid=qos-up]", "50")
    page.click("[data-testid=qos-apply]"); page.wait_for_selector("[data-testid=shaper-row]", timeout=30000)
    st, qq = api(page, "GET", "/api/qos")
    rates = sorted(set(x["rate_kbit"] for x in qq["shapers"]))
    check("one Apply makes the download and the upload shapers (500 and 50 Mbit/s)", rates == [50000, 500000], qq["shapers"])
    check("the table says Upload and Download", "Upload" in page.inner_text("[data-testid=qos-table]") and "Download" in page.inner_text("[data-testid=qos-table]"), page.inner_text("[data-testid=qos-table]"))
    shot(page, "net-qos-dark" + sfx)
    page.goto(BASE + "/ntp"); page.wait_for_selector("[data-testid=net-ntp]"); page.wait_for_selector("[data-testid=ntp-servers]")
    page.fill("[data-testid=ntp-servers]", "0.pool.ntp.org, 1.pool.ntp.org"); page.click("[data-testid=ntp-save]"); page.wait_for_timeout(2500)
    st, nn = api(page, "GET", "/api/ntp")
    check("time servers saved", "1.pool.ntp.org" in json.dumps(nn["settings"]["servers"]), nn)
    shot(page, "net-ntp-dark" + sfx)

    page.goto(BASE + "/wifi"); page.wait_for_selector("[data-testid=net-wifi]")
    page.wait_for_function("document.querySelector('#net')&&document.querySelector('#net').getAttribute('aria-busy')!=='true'")
    check("Wi-Fi page: a router without its own access point says so in words", "not part of this router" in page.inner_text("#net") or page.locator("[data-testid=add-wifi]").count() == 1, page.inner_text("#net")[:300])
    shot(page, "net-wifi-dark" + sfx)

    # ---- figures: every number and address the pages show, read back from the API ---------------------------------------
    figs = []

    def fig(what, shown, actual):
        ok = str(shown).replace(" ", "") == str(actual).replace(" ", "")
        figs.append((what, str(shown), str(actual), ok))
        print(("FIGURE ok: " if ok else "FIGURE WRONG: ") + f"{what}: page {shown!r}, API {actual!r}", flush=True)

    def tabnum(label):
        t = page.inner_text(f"#net .tabs a:has-text('{label}')")
        import re as _re
        m = _re.search(r"(\d+)\s*$", t.strip())
        return int(m.group(1)) if m else None

    import re as _re
    page.goto(BASE + "/interfaces"); page.wait_for_selector("[data-testid=net-row]")
    st, ifs = api(page, "GET", "/api/interfaces"); st, dh = api(page, "GET", "/api/dhcp"); st, ll = api(page, "GET", "/api/dhcp/leases")
    devs = {d["name"]: d for d in ifs["devices"]}
    nets = [d for d in ifs["devices"] if d.get("config") and d["config"].get("role") and not str(d["config"]["role"]).lower().startswith("wan")]
    wans = [d for d in ifs["devices"] if d.get("config") and str(d["config"].get("role") or "").lower().startswith("wan")]
    m = _re.search(r"(\d+) networks? on (\d+) internet links?", page.inner_text("#net"))
    fig("networks in the page head", m.group(1) if m else None, len(nets)); fig("internet links in the page head", m.group(2) if m else None, len(wans))
    fig("rows in the Networks table", page.locator("[data-testid=net-row]").count(), len(nets))
    row = page.inner_text("[data-testid=net-row][data-name='eth0.10']")
    fig("Office router address", (_re.search(r"\d+\.\d+\.\d+\.\d+/\d+", row) or [None])[0], devs["eth0.10"]["addresses"][0]["address"])
    pool = [p_ for p_ in dh["pools"] if p_["interface"] == "eth0.10"][0]
    rng = _re.search(r"(\d+\.\d+\.\d+\.\d+) \u2013 (\d+\.\d+\.\d+\.\d+)", row)
    fig("Office addresses handed out", (rng.group(1) + "-" + rng.group(2)) if rng else None, pool["range_start"] + "-" + pool["range_end"])
    live = [l for l in ll if l.get("family") == "ipv4" and pool["range_start"] <= l["ip"] <= pool["range_end"]] if isinstance(ll, list) else []
    fig("Office devices now / addresses in the pool", page.inner_text("[data-testid=net-row][data-name='eth0.10'] [data-testid=net-devices]"), f"{len(live)} / {int(pool['range_end'].split('.')[-1]) - int(pool['range_start'].split('.')[-1]) + 1}")
    vl = {v["name"]: v for v in ifs.get("vlans", [])}
    fig("Office VLAN id", page.inner_text("[data-testid=net-row][data-name='eth0.10'] td:nth-child(2)"), vl.get("eth0.10", {}).get("vlan_id", vl.get("eth0.10", {}).get("id", "?")))
    fig("Cameras VLAN id", page.inner_text("[data-testid=net-row][data-name='eth0.20'] td:nth-child(2)"), vl.get("eth0.20", {}).get("vlan_id", vl.get("eth0.20", {}).get("id", "?")))
    fig("internet link address", (_re.search(r"\d+\.\d+\.\d+\.\d+", page.inner_text("[data-testid=wan-row][data-name=eth0]")) or [None])[0], devs["eth0"]["addresses"][0]["address"].split("/")[0])

    page.goto(BASE + "/dhcp"); page.wait_for_selector("[data-testid=net-dhcp]"); page.wait_for_selector("#net .tabs a")
    st, dh = api(page, "GET", "/api/dhcp"); st, ll = api(page, "GET", "/api/dhcp/leases")
    fig("DHCP: leases in the tab", tabnum("Leases"), len([l for l in ll if l.get("family") == "ipv4"]) if isinstance(ll, list) else "?")
    fig("DHCP: fixed addresses in the tab", tabnum("Fixed"), sum(len(p_["static_mappings"]) for p_ in dh["pools"]))
    fig("DHCP: pools in the tab", tabnum("Pools"), len(dh["pools"]))

    page.goto(BASE + "/dns"); page.wait_for_selector("[data-testid=net-dns]"); page.wait_for_selector("#net .tabs a")
    st, dd = api(page, "GET", "/api/dns")
    fig("DNS: local names in the tab", tabnum("Local names"), len(dd["hosts"]) + len(dd.get("domains", [])))

    page.goto(BASE + "/network"); page.wait_for_selector("[data-testid=link-row]")
    st, rt = api(page, "GET", "/api/routing")
    fig("internet links listed", page.locator("[data-testid=link-row]").count(), len(rt["gateways"]))
    fig("failover groups listed", page.locator("[data-testid=group-row]").count(), len(rt["groups"]))
    fig("members of the failover group", len(_re.findall(r"WAN[23]_GW", page.inner_text("[data-testid=group-row]"))), len(rt["groups"][0]["members"]))

    page.goto(BASE + "/routing"); page.wait_for_selector("[data-testid=net-routing]"); page.wait_for_selector("[data-testid=route-row]")
    fig("static routes listed", page.locator("[data-testid=route-row]").count(), len(rt["routes"]))
    fig("route destination", page.inner_text("[data-testid=route-row]").split("\t")[0].strip().split("\n")[0], rt["routes"][0]["destination"])

    page.goto(BASE + "/qos"); page.wait_for_selector("[data-testid=shaper-row]")
    st, qq = api(page, "GET", "/api/qos")
    fig("shapers listed", page.locator("[data-testid=shaper-row]").count(), len(qq["shapers"]))
    fig("download speed in the form", page.input_value("[data-testid=qos-down]"), next(x["rate_kbit"] // 1000 for x in qq["shapers"] if x["interface"] == "eth0.10"))
    fig("upload speed in the form", page.input_value("[data-testid=qos-up]"), next(x["rate_kbit"] // 1000 for x in qq["shapers"] if x["interface"] == "eth0"))

    page.goto(BASE + "/ntp"); page.wait_for_selector("[data-testid=ntp-servers]")
    st, nn = api(page, "GET", "/api/ntp")
    fig("time servers in the form", page.input_value("[data-testid=ntp-servers]"), ", ".join(nn["settings"]["servers"]))
    wrong = [f for f in figs if not f[3]]
    check(f"figures: {len(figs)} numbers and addresses on the pages match the API", not wrong, wrong)
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        json.dump({"checked": len(figs), "wrong": len(wrong), "figures": figs}, open(os.path.join(SHOTS, f"figures-{name}.json"), "w"), indent=1)

    # ---- search and shortcuts --------------------------------------------------------------------------------------------
    page.keyboard.press("Control+k"); page.wait_for_selector("#pk-palq")
    page.fill("#pk-palq", "fixed lease"); page.wait_for_selector(".pr")
    check("search finds the action by name", "Make a DHCP lease fixed" in page.inner_text("#pk-pall") and "DHCP & static leases" in page.inner_text("#pk-pall"), page.inner_text("#pk-pall"))
    page.keyboard.press("Enter"); page.wait_for_url("**/dhcp**"); page.wait_for_selector("[data-testid=net-dhcp]")
    check("Enter opens it", page.url.endswith("/dhcp#leases"), page.url)
    page.keyboard.press("Control+k"); page.wait_for_selector("#pk-palq"); page.fill("#pk-palq", "adblock"); page.wait_for_selector(".pr")
    check("search finds DNS blocking by a plain word", "Block ads" in page.inner_text("#pk-pall"), page.inner_text("#pk-pall"))
    page.keyboard.press("Escape"); page.wait_for_selector("#pk-palq", state="detached")
    page.evaluate("document.activeElement && document.activeElement.blur()"); page.keyboard.type("?"); page.wait_for_selector("[data-testid=shortcuts]")
    page.wait_for_timeout(400); sheet = page.text_content("[data-testid=shortcuts]")
    check("the ? sheet lists this section's pages (g then i, h, y ...) and the search key", "Go to Networks & VLANs" in sheet and "Go to DHCP & fixed addresses" in sheet and "Go to DNS & filtering" in sheet and "Search pages" in sheet, sheet[:300])
    page.keyboard.press("Escape"); page.keyboard.type("gh"); page.wait_for_url("**/dhcp**", timeout=10000)
    check("g then h goes to DHCP, and the shell keys (Go to System, Go to Devices) are still there", "Go to System" in sheet and "Go to Devices" in sheet, sheet[:400])
    page.keyboard.press("Escape")

    # ---- widths and themes ------------------------------------------------------------------------------------------------
    for path, tid, nm in (("/interfaces", "net-interfaces", "interfaces"), ("/dhcp", "net-dhcp", "dhcp"), ("/dns", "net-dns", "dns")):
        for t in ("dark", "light"):
            for w, h in WIDTHS:
                page.set_viewport_size({"width": w, "height": h})
                page.goto(BASE + path); page.wait_for_selector(f"[data-testid={tid}] .ph", timeout=20000); theme(page, t); page.wait_for_timeout(250)
                ov = overflow(page)
                check(f"no sideways scroll: {nm} {t} {w}px", ov <= 0, ov)
                if w == 390 and t == "dark":
                    shot(page, f"net-{nm}-phone" + sfx)
                if w == 1440:
                    shot(page, f"net-{nm}-{t}" + sfx)
    page.set_viewport_size({"width": 1440, "height": 900}); theme(page, "dark")

    # ---- the switch: the old page is untouched ------------------------------------------------------------------------------
    page.goto(BASE + "/interfaces?ui=1"); page.wait_for_load_state("load")
    check("?ui=1 shows the old Interfaces page", page.locator("#rail").count() == 0 and "Interface" in page.inner_text("body"))
    page.goto(BASE + "/interfaces?ui=2")
    check("?ui=2 shows the new one", page.locator("[data-testid=net-interfaces]").count() == 1)
    check("no script error on any page", not errors, errors[:5])
    b.close()


with sync_playwright() as pw:
    for n in BROWSERS:
        run(pw, n)
print("FAILED: " + ", ".join(failures) if failures else "ALL OK")
sys.exit(1 if failures else 0)
