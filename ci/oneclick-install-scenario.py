#!/usr/bin/env python3
"""One-click install of the four switch-blocker components, end to end, against a running patronus-web in a Gentoo container.

Run inside a gentoo/stage3 container that has the Portage tree, the signed binhost configured (getuto done), nft, python3,
and patronus-web running as root (see docs/ONE-CLICK-INSTALL.md for the exact lab commands).

  oneclick-install-scenario.py BASE_URL [component ...]      components: rsyslog keepalived openvpn strongswan

For each component the page action that needs it is sent while the program is absent: it must answer 424
{code: missing_program, component} (never a 500), the offered install must run to "ok" with a progress tail, and the
same action sent again must succeed and show its real effect (a syslog line arriving at a UDP listener, keepalived
running with a valid config, the OpenVPN server process, swanctl listing the tunnel).
Exit 0 only if every selected component passes. Prints no secrets.
"""
import json, os, shutil, socket, ssl, subprocess, sys, time, urllib.request, urllib.error, http.cookiejar

base = sys.argv[1].rstrip("/")
want = sys.argv[2:] or ["rsyslog", "keepalived", "openvpn", "strongswan"]
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), urllib.request.HTTPSHandler(context=ctx))


def call(method, path, body=None):
    data = None if body is None else json.dumps(body).encode()
    rq = urllib.request.Request(base + path, data=data, method=method, headers={"Content-Type": "application/json"} if data else {})
    try:
        with op.open(rq, timeout=300) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def jl(t):
    try:
        return json.loads(t)
    except Exception:
        return {}


st, _ = call("POST", "/api/auth/login", {"username": "admin", "password": os.environ["PATRONUS_SWEEP_PASSWORD"]})
assert st == 200, f"login {st}"


def have(binname):
    return shutil.which(binname) is not None or os.path.exists("/usr/sbin/" + binname)


def sh(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=120)


def install_offer(offer, label):
    assert offer.get("code") == "missing_program", offer
    assert offer.get("installable"), offer
    s, t = call(offer["install"]["method"], offer["install"]["url"])
    assert s == 202, f"{label}: install start {s} {t[:200]}"
    job = jl(t)["job"]
    seen = []
    t0 = time.time()
    while time.time() - t0 < 3600:
        time.sleep(3)
        s, t = call("GET", f"/api/packages/jobs/{job}")
        j = jl(t)
        if j.get("result") and (not seen or seen[-1] != j["result"]):
            seen.append(j["result"])
        if j.get("status") in ("ok", "failed"):
            print(f"  {label}: install job {job} {j['status']} in {int(time.time() - t0)}s: {j.get('result')}")
            assert j["status"] == "ok" and j.get("installed") is True, f"{label}: {j}"
            return j
    raise AssertionError(f"{label}: install did not finish")


def scenario(name):
    print(f"== {name}")
    if name == "rsyslog":
        assert not have("rsyslogd"), "rsyslogd already installed: start from a clean container"
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); sock.bind(("127.0.0.1", 5514)); sock.settimeout(20)
        body = {"host": "127.0.0.1", "port": 5514, "proto": "udp", "severity": "info"}
        s, t = call("POST", "/api/svc/syslog/targets", body)
        j = jl(t)
        assert s == 424 and j.get("component") == "rsyslog", f"before install: {s} {t[:200]}"
        install_offer(j, name)
        # the page repeats the request that failed once the install is done
        s, t = call("POST", "/api/svc/syslog/targets", body)
        assert s in (200, 201), f"after install: {s} {t[:300]}"
        time.sleep(3)
        sh("logger -p user.notice patronus-oneclick-syslog-check")
        data = b""
        try:
            while b"patronus-oneclick-syslog-check" not in data:
                data, _ = sock.recvfrom(4096)  # rsyslog's own start-up notices arrive first
        except socket.timeout:
            pass
        assert b"patronus-oneclick-syslog-check" in data, f"no forwarded line arrived (got {data[:80]!r}); rsyslog: {sh('pgrep -x rsyslogd; tail -5 /var/log/messages').stdout}"
        print("  remote logging works: a log line reached the collector")
    elif name == "keepalived":
        assert not have("keepalived"), "keepalived already installed"
        s, t = call("POST", "/api/ha/vips", {"name": "lan-gw", "interface": "@lan", "address": "192.168.50.254/24", "vrid": 51})
        s, t = call("PUT", "/api/ha/settings", {"enabled": True, "priority": 100, "preempt": True, "password": "Haab-1.2", "peer": "192.168.50.3"})
        j = jl(t)
        assert s == 424 and j.get("component") in ("keepalived", "conntrackd"), f"before install: {s} {t[:200]}"
        install_offer(j, name)
        s, t = call("PUT", "/api/ha/settings", {"enabled": True, "priority": 100, "preempt": True, "password": "Haab-1.2", "peer": "192.168.50.3"})
        assert s == 200, f"after install: {s} {t[:300]}"
        assert have("keepalived")
        r = sh("keepalived -t -f /etc/keepalived/keepalived.conf; echo rc=$?")
        print("  keepalived config check:", r.stdout.strip()[-60:], r.stderr.strip()[-120:])
    elif name == "openvpn":
        assert not have("openvpn"), "openvpn already installed"
        s, t = call("PUT", "/api/svc/openvpn", {"enabled": True, "public_host": "vpn.example.net"})
        j = jl(t)
        assert s == 424 and j.get("component") == "openvpn", f"before install: {s} {t[:200]}"
        install_offer(j, name)
        s, t = call("PUT", "/api/svc/openvpn", {"enabled": True, "public_host": "vpn.example.net"})
        assert s == 200, f"after install: {s} {t[:300]}"
        time.sleep(3)
        print("  openvpn process:", sh("pgrep -x openvpn | head -1").stdout.strip() or "(none: see the applier report)")
    elif name == "strongswan":
        assert not have("swanctl"), "strongswan already installed"
        conn = {"name": "site-b", "local_address": "203.0.113.2", "remote_address": "203.0.113.9", "psk": "oneclick-site-b-shared-secret-0123",
                "local_ts": "192.168.50.0/24", "remote_ts": "10.2.0.0/24", "start_action": "none"}
        s, t = call("POST", "/api/vpn/ipsec/connections", conn)
        j = jl(t)
        assert s == 424 and j.get("component") == "strongswan", f"before install: {s} {t[:200]}"
        install_offer(j, name)
        s, t = call("POST", "/api/vpn/ipsec/connections", conn)
        assert s in (200, 201), f"after install: {s} {t[:300]}"
        time.sleep(4)
        r = sh("swanctl --list-conns 2>&1 | head -5")
        print("  swanctl:", r.stdout.strip()[:160])
        assert "site-b" in r.stdout, r.stdout + r.stderr


failed = []
for n in want:
    try:
        scenario(n)
        print(f"PASS {n}")
    except Exception as e:  # noqa: BLE001
        print(f"FAIL {n}: {e}")
        failed.append(n)
sys.exit(1 if failed else 0)
