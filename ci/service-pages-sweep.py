#!/usr/bin/env python3
"""Sweep every service page of a running patronus-web: no page may end in "X is not installed" as an HTTP 500.

Usage: service-pages-sweep.py BASE_URL [--install] [--out FILE]
  PATRONUS_SWEEP_USER (default admin) / PATRONUS_SWEEP_PASSWORD log in.
For each service page (the /api/svc catalog plus the dedicated pages: IPsec/VPN, high availability, DNS, NTP,
DHCP, packages, certificates, ...): load the page, read its API, and try to switch it on. A failure caused by a
missing program must be a 424 {code: missing_program, component, install}; with --install the sweep then installs
the component through that offer, waits for the job and repeats the request, which must no longer fail that way.
Exit 1 if any page answers 5xx, or any 4xx/5xx body says "not installed" without the 424 offer.
"""
import json, ssl, sys, time, os, urllib.request, urllib.error, http.cookiejar

base = sys.argv[1].rstrip("/")
install = "--install" in sys.argv
# --install installs every offered component; --install-only a,b,c limits that to the named ones (others are only checked for the offer)
install_only = set(sys.argv[sys.argv.index("--install-only") + 1].split(",")) if "--install-only" in sys.argv else None
if install_only is not None:
    install = True
out = sys.argv[sys.argv.index("--out") + 1] if "--out" in sys.argv else None
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
jar = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), urllib.request.HTTPSHandler(context=ctx))


def call(method, path, body=None, timeout=120):
    data = None if body is None else json.dumps(body).encode()
    rq = urllib.request.Request(base + path, data=data, method=method, headers={"Content-Type": "application/json"} if data else {})
    try:
        with op.open(rq, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def js(t):
    try:
        return json.loads(t)
    except Exception:
        return None


st, _ = call("POST", "/api/auth/login", {"username": os.environ.get("PATRONUS_SWEEP_USER", "admin"), "password": os.environ["PATRONUS_SWEEP_PASSWORD"]})
assert st == 200, f"login failed: {st}"

results, failing = [], []


def judge(name, method, path, body=None):
    st, text = call(method, path, body)
    note = ""
    ok = True
    if st >= 500:
        ok = False
        note = f"HTTP {st}: {text[:200]}"
    elif st >= 400 and "not installed" in text.lower() and st != 424:
        ok = False
        note = f"HTTP {st} says not installed without an install offer: {text[:200]}"
    elif st == 424:
        j = js(text) or {}
        if j.get("code") != "missing_program" or not j.get("component"):
            ok = False
            note = f"424 without missing_program body: {text[:200]}"
        elif install and install_only is not None and j.get("component") not in install_only:
            note = f"offer ok ({j.get('component')}; not installed by this run)"
        elif install:
            if not j.get("installable") or not j.get("install"):
                ok = False
                note = f"cannot install {j['component']}: {text[:200]}"
            else:
                s2, t2 = call(j["install"]["method"], j["install"]["url"])
                job = (js(t2) or {}).get("job")
                if s2 != 202 or job is None:
                    ok = False
                    note = f"install start failed: {s2} {t2[:200]}"
                else:
                    for _ in range(900):
                        time.sleep(2)
                        s3, t3 = call("GET", f"/api/packages/jobs/{job}")
                        jj = js(t3) or {}
                        if jj.get("status") in ("ok", "failed"):
                            break
                    if jj.get("status") != "ok" or jj.get("installed") is False:
                        ok = False
                        note = f"install of {j['component']} ended {jj.get('status')}: {jj.get('tail', '')[-300:]}"
                    else:
                        st, text = call(method, path, body)
                        note = f"installed {j['component']} then HTTP {st}"
                        if st >= 500 or (st == 424):
                            ok = False
                            note += f": {text[:300]}"
        else:
            note = f"offer ok ({j['component']})"
    r = {"page": name, "request": f"{method} {path}", "status": st, "ok": ok, "note": note}
    results.append(r)
    if not ok:
        failing.append(r)
    print(("ok   " if ok else "FAIL ") + f"{name:22} {method} {path} -> {st} {note}")


# the service pages of the catalog
st, text = call("GET", "/api/svc")
cat = js(text)
slugs = []
if isinstance(cat, list):
    slugs = [c.get("slug") or c.get("id") for c in cat]
elif isinstance(cat, dict):
    items = cat.get("services") or cat.get("pages") or []
    slugs = [c.get("slug") or c.get("id") for c in items] if items else list(cat.keys())
slugs = [s for s in slugs if s]
assert slugs, f"no service pages found in /api/svc: {text[:200]}"
# what it takes to switch a page on with a valid configuration (the catalog's own schema says what is required);
# an unlisted page is switched on with just {"enabled": true}
PLANS = {
    "syslog": [("POST", "/api/svc/syslog/targets", {"host": "192.0.2.9", "port": 514, "proto": "udp", "severity": "info"})],
    "netflow": [("PUT", "/api/svc/netflow", {"enabled": True, "collector": "192.0.2.9", "interface": "@lan"})],
    "igmp": [("POST", "/api/svc/igmp/downstream", {"iface": "@lan"}), ("PUT", "/api/svc/igmp", {"enabled": True, "upstream": "@wan"})],
    "mdns": [("POST", "/api/svc/mdns/interfaces", {"iface": "@lan"}), ("POST", "/api/svc/mdns/interfaces", {"iface": "@wan"}), ("PUT", "/api/svc/mdns", {"enabled": True})],
    "udp-relay": [("POST", "/api/svc/udp-relay/rules", {"iface": "@lan", "ports": "1900", "targets": "@wan"}), ("PUT", "/api/svc/udp-relay", {"enabled": True})],
    "l2tp": [("POST", "/api/svc/l2tp/users", {"username": "sweep1", "password": "Sweep-Passw0rd-1"}), ("PUT", "/api/svc/l2tp", {"enabled": True})],
    "frr": [("POST", "/api/svc/frr/bgp_networks", {"prefix": "192.0.2.0/24"}), ("PUT", "/api/svc/frr", {"bgp_enabled": True, "bgp_asn": 65001, "router_id": "192.0.2.1"}),
            ("POST", "/api/svc/frr/ospf_interfaces", {"iface": "@lan"}), ("PUT", "/api/svc/frr", {"ospf_enabled": True})],
    "vrf": [("POST", "/api/svc/vrf/vrfs", {"name": "sweepvrf", "table_id": 1001})],
    "wol": [("POST", "/api/svc/wol/hosts", {"name": "sweep-pc", "mac": "02:00:00:00:00:01"})],
    "kea-ddns": [("PUT", "/api/svc/kea-ddns", {"enabled": True, "forward_zone": "lan.example"})],
    "edge": [("PUT", "/api/svc/edge", {"enabled": True, "dashboard_url": "https://dashboard.example.net", "name": "sweep-edge"})],
}
OFF = {"frr": ("PUT", "/api/svc/frr", {"bgp_enabled": False, "ospf_enabled": False})}
# pages whose settings have no "enabled" switch (a list of rows only) are not switched off
NO_SWITCH = {"syslog", "vrf", "wol"}
for s in slugs:
    judge(f"svc/{s}", "GET", f"/svc/{s}")
    judge(f"svc/{s}", "GET", f"/api/svc/{s}")
    for m, pth, b in PLANS.get(s, [("PUT", f"/api/svc/{s}", {"enabled": True})]):
        judge(f"svc/{s}", m, pth, b)
    if s in OFF:
        judge(f"svc/{s}", *OFF[s])
    elif s not in NO_SWITCH:
        judge(f"svc/{s}", "PUT", f"/api/svc/{s}", {"enabled": False})

# dedicated pages
for name, page, api, put in [
    ("vpn", "/vpn", "/api/vpn", None),
    ("ipsec", "/vpn", "/api/vpn/ipsec/tunnels", None),
    ("ha", "/ha", "/api/ha", ("/api/ha/settings", {"enabled": True})),
    ("dns", "/dns", "/api/dns", None),
    ("ntp", "/ntp", "/api/ntp", None),
    ("dhcp", "/dhcp", "/api/dhcp", None),
    ("packages", "/packages", "/api/packages", None),
]:
    judge(name, "GET", page)
    judge(name, "GET", api)
    if put:
        judge(name, "PUT", put[0], put[1])

judge("ipsec", "POST", "/api/vpn/ipsec/connections", {"name": "sweep-b", "local_address": "203.0.113.2", "remote_address": "203.0.113.9",
      "psk": "sweep-shared-secret-0123456789", "local_ts": "192.168.50.0/24", "remote_ts": "10.2.0.0/24", "start_action": "none"})
judge("ha", "POST", "/api/ha/vips", {"name": "sweep-gw", "interface": "@lan", "address": "192.168.50.254/24", "vrid": 51})
judge("ha", "PUT", "/api/ha/settings", {"enabled": True, "priority": 100, "preempt": True, "password": "Haab-1.2", "peer": "192.168.50.3"})

pages = sorted({r["page"] for r in results})
summary = {"service_pages_checked": len(pages), "service_pages_failing": len({r["page"] for r in failing}), "requests": len(results), "failing": failing}
print(json.dumps({k: v for k, v in summary.items() if k != "failing"}))
if out:
    json.dump({**summary, "results": results}, open(out, "w"), indent=1)
sys.exit(1 if failing else 0)
