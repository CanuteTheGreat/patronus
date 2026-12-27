"""Installed Patronus image: custom DHCP options per pool (OPNsense/pfSense parity, ledger SV-004). Init-agnostic (OpenRC and systemd).

fw  = Patronus installed from the ISO by the unattended installer; WAN = QEMU user net, LAN = hub `lan` (enp0s2, 10.77.0.1/24)
cli = Alpine live on the same hub: a real second kernel whose busybox udhcpc requests the options and dumps what the server really sent

Proves on the SHIPPED image: the API validates (reserved/managed codes, range, newline injection, duplicates), the options are stored
and listed, and a LAN client that asks for a lease RECEIVES them: tftp-server (66), boot-file (67), classless routes (121), WINS (44),
domain search (119), a raw 252 (WPAD) string and a vendor-encapsulated option 43. Run for the DHCP backend the image uses and, when
the image also has the other one, again after switching backend (dnsmasq and Kea are rendered from the same stored options).

    python3 -m vmtest run scenarios/installed_dhcp_options.py --arg iso=patronus-...iso
"""
import json
import os
import re
import sys
import struct
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from vmtest import Disk, Network, Nic, NodeSpec, Test, cache  # noqa: E402
from vmtest import payload  # noqa: E402
from vmtest.recipes import PROJECTS, PW, make_answers, unattended_install  # noqa: E402

ALPINE = ("https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/x86_64/alpine-virt-3.24.4-x86_64.iso",
          "157d353f8e54252cad2d9812a0d56bb7fa2231fc154a110e1d180d7480ef8b4f")
WAN, LAN = "enp0s1", "enp0s2"
LAN_IP, POOL = "10.77.0.1", ("10.77.0.100", "10.77.0.199")
WAN_MAC, LAN_MAC, CLIENT_MAC = "52:54:00:01:00:00", "52:54:00:01:00:01", "52:54:00:02:00:01"

OPTIONS = [
    {"name": "tftp-server", "value": "tftp.lan.example"},
    {"name": "boot-file", "value": "pxelinux.0"},
    {"name": "wins", "value": "10.77.0.7, 10.77.0.8"},
    {"name": "domain-search", "value": "lan.example corp.example"},
    {"name": "classless-routes", "value": "10.99.0.0/16 via 10.77.0.2; 0.0.0.0/0 via 10.77.0.1"},
    {"code": 252, "type": "string", "value": "http://wpad.lan.example/wpad.dat"},
    {"vendor": True, "code": 1, "type": "string", "value": "vmtest"},
    {"vendor": True, "code": 2, "type": "uint8", "value": "7"},
]

# the client: busybox udhcpc asks for these options and the script writes what it got (env of the `bound` event) to a file
UDHCPC_SCRIPT = r'''#!/bin/sh
[ "$1" = bound ] || [ "$1" = renew ] || exit 0
env | sort > /tmp/udhcpc.env
ip addr flush dev "$interface"; ip addr add "$ip/$mask" dev "$interface"
'''
REQUEST = "-O tftp -O bootfile -O wins -O search -O staticroutes -O 252 -O 43 -O 66 -O 67"

API_PY = r'''
import json, ssl, sys, urllib.request, urllib.error, http.cookiejar
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
jar = http.cookiejar.MozillaCookieJar("/tmp/fwapi.jar")
try: jar.load(ignore_discard=True)
except OSError: pass
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), urllib.request.HTTPSHandler(context=ctx))
def call(m, p, body=None):
    r = urllib.request.Request(sys.argv[4] + p, method=m, data=None if body is None else json.dumps(body).encode(), headers={"content-type": "application/json"})
    try:
        x = op.open(r, timeout=180); return x.status, x.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()
m, p = sys.argv[1], sys.argv[2]
body = json.loads(sys.argv[3]) if sys.argv[3] != "-" else None
s, b = call(m, p, body)
if s == 401:
    ls, lb = call("POST", "/api/auth/login", {"username": sys.argv[5], "password": sys.argv[6]})
    if ls != 200: print("HTTP", ls); print(lb); sys.exit(0)
    jar.save(ignore_discard=True); s, b = call(m, p, body)
print("HTTP", s); print(b)
'''



def _tmp(text, suffix=".sh"):
    f = tempfile.NamedTemporaryFile("w", suffix=suffix, delete=False)
    f.write(text)
    f.close()
    return f.name


def wire_options(pcap):
    """{code: bytes} of the LAST DHCP server->client packet (OFFER/ACK) on the hub's capture: what the server really put on the wire.
    (busybox udhcpc exports no variable for an option it has no name for, e.g. 252.)"""
    d = open(pcap, "rb").read()
    last, o = {}, 24
    while o + 16 <= len(d):
        incl = struct.unpack("<I", d[o + 8:o + 12])[0]
        f = d[o + 16:o + 16 + incl]
        o += 16 + incl
        if len(f) < 42 or f[12:14] != b"\x08\x00" or f[23] != 17:
            continue
        ihl = (f[14] & 15) * 4
        udp = f[14 + ihl:]
        if len(udp) < 8 or struct.unpack(">HH", udp[:4]) != (67, 68):
            continue
        dh = udp[8:]
        if len(dh) < 240 or dh[236:240] != b"\x63\x82\x53\x63":
            continue
        opts, i = {}, 240
        while i < len(dh) and dh[i] != 255:
            if dh[i] == 0:
                i += 1
                continue
            opts[dh[i]] = dh[i + 2:i + 2 + dh[i + 1]]
            i += 2 + dh[i + 1]
        if opts.get(53, b"")[:1] in (b"\x02", b"\x05"):
            last = opts
    return last


def define(args):
    P = PROJECTS["patronus"]
    answers, key = make_answers("patronus")
    fw = NodeSpec(name="fw", mem=int(args.get("mem", 3072)), cpus=2, iso=args.get("iso"), iso_media="usb", firmware="uefi",
                  disks=payload.disks(args, [Disk("24G")]), extra_drives=[(answers, "usb")], ssh_key=key, login_password=PW, console_menu_key="8", boot_timeout=420,
                  nics=[Nic("user", forwards={}, mac=WAN_MAC), Nic("lan", mac=LAN_MAC)])
    cli = NodeSpec(name="cli", mem=512, cpus=1, iso=args.get("client_iso") or cache.fetch(*ALPINE), disks=[Disk("1G")],
                   nics=[Nic("user", forwards={}), Nic("lan", mac=CLIENT_MAC)])

    def run(m):
        fw, cli = m.fw, m.cli

        def api(method, path, body=None, timeout=240):
            arg = "-" if body is None else "'" + json.dumps(body).replace("'", "'\\''") + "'"
            out = fw.succeed(f"python3 /tmp/fwapi.py {method} {path} {arg} https://127.0.0.1:{P['port']} {P['web_user']} '{PW}'", timeout=timeout)
            head, _, rest = out.strip().partition("\n")
            code = int(head.split()[1])
            try:
                return code, json.loads(rest)
            except ValueError:
                return code, rest

        def ask(label):
            """The client asks for a lease; returns the env udhcpc's script saw as a dict."""
            cli.succeed("ip addr flush dev eth1; ip link set eth1 up; rm -f /tmp/udhcpc.env")
            cli.wait_until_succeeds(f"udhcpc -i eth1 -n -q -t 3 -T 2 -s /tmp/udhcpc.sh {REQUEST} >/dev/null 2>&1 && test -s /tmp/udhcpc.env", 150, 5)
            raw = cli.succeed("cat /tmp/udhcpc.env")
            m.check(f"client-env-{label}", True, raw[-1500:])
            return dict(ln.split("=", 1) for ln in raw.splitlines() if "=" in ln)

        def check_client(env, label):
            g = lambda *keys: next((env[k] for k in keys if k in env), "")
            m.check(f"client-got-tftp-server-66-{label}", "tftp.lan.example" in g("tftp", "opt66", "sname"), g("tftp", "opt66"))
            m.check(f"client-got-boot-file-67-{label}", "pxelinux.0" in g("boot_file", "bootfile", "opt67"), g("boot_file", "bootfile", "opt67"))
            m.check(f"client-got-wins-44-{label}", "10.77.0.7" in g("wins", "opt44") and "10.77.0.8" in g("wins", "opt44"), g("wins", "opt44"))
            m.check(f"client-got-domain-search-119-{label}", "lan.example" in g("search", "opt119") and "corp.example" in g("search", "opt119"), g("search", "opt119"))
            rt = g("staticroutes", "opt121")
            m.check(f"client-got-classless-routes-121-{label}", "10.99.0.0/16" in rt and "10.77.0.2" in rt, rt)
            wire = wire_options(os.path.join(m.out, "net-lan.pcap"))
            wpad = wire.get(252, b"")
            m.check(f"server-sent-option-252-wpad-{label}", wpad == b"http://wpad.lan.example/wpad.dat", repr(wpad))
            v43 = g("opt43", "vendor_specific").lower().replace(" ", "").replace(":", "")
            m.check(f"client-got-vendor-option-43-{label}", "0106766d74657374" in v43 or "vmtest" in g("opt43", "vendor_specific"), v43)
            m.check(f"server-sent-vendor-option-43-{label}", wire.get(43, b"") == bytes.fromhex("0106766d74657374020107"), repr(wire.get(43)))

        m.phase("install the firewall, boot the client")
        payload.provision(m, fw, args, unattended_install)
        cli.start()
        cli.wait_for_shell()
        cli.succeed("ip link set eth1 up")
        fw.start()
        m.check("fw-boots-to-login", fw.q.expect(r"login:", fw.T(420)), "")
        fw.wait_for_shell()
        fw.wait_for_unit(P["svc"], 300)
        fw.wait_until_succeeds(f"timeout 3 bash -c ': </dev/tcp/127.0.0.1/{P['port']}'", 120, 3)
        payload.deploy(m, fw, args)       # base_disk + payload_dir: the changed binaries, as an update would put them on the installed daily image
        fw.wait_until_succeeds(f"timeout 3 bash -c ': </dev/tcp/127.0.0.1/{P['port']}'", 120, 3)
        fw.put_file(_tmp(API_PY, ".py"), "/tmp/fwapi.py")
        cli.put_file(_tmp(UDHCPC_SCRIPT), "/tmp/udhcpc.sh", mode="755")

        m.phase("wizard: LAN with a DHCP pool")
        code, r = api("POST", "/api/setup/apply", {"wan_interface": WAN, "wan_mode": "dhcp", "lan_interface": LAN, "lan_ipv4": f"{LAN_IP}/24",
                                                   "dhcp": True, "dhcp_start": POOL[0], "dhcp_end": POOL[1], "force": True})
        m.check("wizard-answers-200", code == 200 and r.get("completed") is True, f"{code} {str(r)[:200]}")
        code, d = api("GET", "/api/dhcp")
        pools = d.get("pools", []) if isinstance(d, dict) else []
        pool = next((p for p in pools if p.get("interface") == LAN), None)
        m.check("lan-pool-exists", pool is not None, str(pools)[:200])
        pid = pool["id"]
        base = {"interface": pool["interface"], "range_start": pool["range_start"], "range_end": pool["range_end"], "enabled": True,
                "lease_time": pool.get("lease_time", 3600)}

        m.phase("validation: bad options are refused and change nothing")
        bad = {"managed-code-53": [{"code": 53, "type": "hex", "value": "01"}],
               "managed-router-3": [{"code": 3, "type": "ip", "value": "10.0.0.1"}],
               "code-out-of-range": [{"code": 300, "type": "string", "value": "x"}],
               "newline-injection": [{"code": 250, "type": "string", "value": "a\ndhcp-option=3,6.6.6.6"}],
               "unknown-name": [{"name": "nope", "value": "x"}],
               "bad-ip": [{"code": 250, "type": "ip", "value": "999.1.1.1"}],
               "duplicate": [{"code": 250, "type": "string", "value": "a"}, {"code": 250, "type": "string", "value": "b"}],
               "too-long": [{"code": 250, "type": "string", "value": "x" * 300}]}
        for name, opts in bad.items():
            code, r = api("PUT", f"/api/dhcp/pools/{pid}", dict(base, options=opts))
            m.check(f"refused-{name}", code in (400, 422), f"HTTP {code} {str(r)[:160]}")
        code, d = api("GET", "/api/dhcp")
        left = next(p for p in d["pools"] if p["id"] == pid)
        m.check("refused-options-left-the-pool-unchanged", not left.get("options"), str(left.get("options")))

        m.phase("save the options through the API")
        code, r = api("PUT", f"/api/dhcp/pools/{pid}", dict(base, options=OPTIONS))
        m.check("options-accepted", code == 200, f"HTTP {code} {str(r)[:200]}")
        code, d = api("GET", "/api/dhcp")
        got = next(p for p in d["pools"] if p["id"] == pid).get("options", [])
        m.check("options-are-listed-back", len(got) == len(OPTIONS) and {o.get("code") for o in got} >= {66, 67, 44, 119, 121, 252}, str(got)[:300])
        code, page = api("GET", "/dhcp")
        m.check("dhcp-page-shows-the-options-field", code == 200 and "options_text" in str(page) and "tftp-server" in str(page), f"HTTP {code}")
        code, r = api("POST", "/api/dhcp/apply", {})
        m.check("dhcp-apply-ok", code in (200, 202, 204), f"HTTP {code} {str(r)[:160]}")
        fw.wait_until_succeeds("ss -lun | grep -q ':67 '", 60, 2)
        _, st = api("GET", "/api/dhcp")
        backend = (st.get("backend_effective") or "dnsmasq") if isinstance(st, dict) else "dnsmasq"
        m.check("effective-backend", True, backend)
        conf = fw.succeed("cat /etc/kea/kea-dhcp4.conf" if "kea" in backend else "cat /etc/dnsmasq.conf")
        m.check(f"rendered-conf-carries-the-options-{backend}", ("dhcp-option-force" in conf and ",66," in conf) or '"code": 66' in conf, conf[-400:])
        m.check(f"no-injected-line-in-conf-{backend}", "6.6.6.6" not in conf, "")

        m.phase(f"client receives the options ({backend})")
        check_client(ask(backend), backend)

        m.phase("the other backend, when the image has it")
        other = "dnsmasq" if "kea" in backend else "kea"
        have = fw.execute("test -x /usr/sbin/kea-dhcp4")[0] == 0 if other == "kea" else fw.execute("test -x /usr/sbin/dnsmasq")[0] == 0
        if have:
            code, r = api("PUT", "/api/dhcp/settings", {"backend": other})
            m.check(f"backend-switched-to-{other}", code == 200, f"HTTP {code} {str(r)[:160]}")
            fw.wait_until_succeeds(f"test -s {'/etc/kea/kea-dhcp4.conf' if other == 'kea' else '/etc/dnsmasq.conf'}", 60, 2)
            check_client(ask(other), other)
        else:
            m.check(f"image-has-no-{other}", True, "single-backend run")

        m.phase("options survive a reboot")
        fw.reboot()
        fw.wait_for_shell()
        fw.wait_for_unit(P["svc"], 300)
        fw.wait_until_succeeds(f"timeout 3 bash -c ': </dev/tcp/127.0.0.1/{P['port']}'", 120, 3)
        fw.put_file(_tmp(API_PY, ".py"), "/tmp/fwapi.py")
        code, d = api("GET", "/api/dhcp")
        got = next(p for p in d["pools"] if p["id"] == pid).get("options", [])
        m.check("options-survive-reboot", len(got) == len(OPTIONS), str(got)[:200])
        check_client(ask("after-reboot"), "after-reboot")

    return Test("installed-dhcp-options", nodes=[fw, cli], networks=[Network("lan")], run=run, timeout=5400,
                description="installed Patronus: custom DHCP options reach a real client (66/67/121/44/119/252/43), both backends")
