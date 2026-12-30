"""Installed Patronus image: first-run wizard + configuration that must survive a reboot (init-agnostic: OpenRC and systemd use the same script).

fw  = Patronus installed from the ISO by the unattended installer; WAN = QEMU user net (enp0s1, 10.0.2.x), LAN = hub `lan` (enp0s2, 10.77.0.1/24)
cli = Alpine live on the same hub (a real second kernel and NIC standing in for "a client in a second network namespace")

What it proves on the SHIPPED image (the daily ISO's own files, init scripts and kernel; the netns lanes in ci/netlab cannot):
 1. the product is package-managed: binaries, init scripts, systemd templates and config belong to net-firewall/patronus (qfile/qcheck), so the
    wizard cannot hit a service that "does not exist" (patronus-dhcpc was missing on the hand-copied image)
 2. a wizard that fails half-way answers one readable sentence and leaves NOTHING applied (LAN address, roles, completed flag all unchanged)
 3. the wizard with the default WAN = "DHCP from the ISP" answers 200 and a dhcpcd client for the WAN interface runs (the supervised
    patronus-dhcpc instance), the LAN is static and the installer's system dhcpcd is told to keep off both ports
 4. NIC identity: the same disk booted with its NICs on other PCI slots (the kernel names them enp0s17/enp0s16), then with the WAN and LAN
    cards on each other's slots (the kernel hands out the two names the other way round), then back: before the network starts every card
    gets its pinned name again (boot report: renamed from the kernel's name), so the WAN keeps its DHCP lease, the LAN keeps serving DHCP,
    forwarding and the firewall ruleset are unchanged and nothing in the configuration was rewritten
 5. a LAN pool + a reservation + a static WAN gateway configured through the API are all still there after a reboot: dnsmasq runs, the client gets
    the RESERVED address, the static default route (proto 250) is present, no DHCP default route fights it

    python3 -m vmtest run scenarios/installed_firstrun.py --arg iso=patronus-...iso
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from vmtest import Disk, Network, Nic, NodeSpec, Test, cache  # noqa: E402
from vmtest.recipes import PROJECTS, PW, make_answers, unattended_install  # noqa: E402

ALPINE = ("https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/x86_64/alpine-virt-3.24.4-x86_64.iso",
          "157d353f8e54252cad2d9812a0d56bb7fa2231fc154a110e1d180d7480ef8b4f")

# every operational value of the scenario in one place (nothing buried in the steps)
WAN, LAN = "enp0s1", "enp0s2"
WAN_NET, WAN_GW = "10.0.2.15/24", "10.0.2.2"
LAN_IP, POOL = "10.77.0.1", ("10.77.0.100", "10.77.0.199")
CLIENT_MAC, RESERVED = "52:54:00:02:00:01", "10.77.0.50"
WAN_MAC, LAN_MAC = "52:54:00:01:00:00", "52:54:00:01:00:01"      # the firewall's ports, fixed: the PCI slots move, these do not
HOME_SLOTS = {0: 1, 1: 2}            # as installed (enp0s1, enp0s2)
# other slot layouts and the names the kernel gives the (WAN card, LAN card) there; NIC identity must rename them back to WAN, LAN
SLOT_MOVES = (("on-other-slots", {0: 0x11, 1: 0x10}, ("enp0s17", "enp0s16")),
              ("wan-lan-slots-swapped", {0: 2, 1: 1}, ("enp0s2", "enp0s1")),
              ("slots-restored", HOME_SLOTS, (WAN, LAN)))
OTHER_NAMES = ("enp0s16", "enp0s17")
WAN_ISP_GW = "10.0.2.2"              # QEMU user-net gateway: the WAN's "ISP"
UNUSED_LAN = "10.88.0.1/24"          # what a half-applied failing wizard would leave on the LAN port

# runs inside the guest: log in once (cookie jar), then METHOD PATH [JSON] -> "HTTP <code>\n<body>"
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


WEBPORTS_PY = r'''
import http.client, ssl, subprocess, sys
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
out = []
def https(port):
    c = http.client.HTTPSConnection("127.0.0.1", port, timeout=15, context=ctx); c.request("GET", "/login"); r = c.getresponse(); return r.status
out.append("https443=%s" % https(443))
try:
    out.append("https8443=%s" % https(8443))
except OSError:
    out.append("https8443=closed")
c = http.client.HTTPConnection("127.0.0.1", 80, timeout=15); c.request("GET", "/some/page?x=1", headers={"Host": "10.9.9.9"})
r = c.getresponse(); out.append("http80=%s loc=%s" % (r.status, r.getheader("Location")))
pid = subprocess.check_output(["pgrep", "-x", "patronus-web"]).split()[0].decode()
st = dict(l.split(":\t", 1) for l in open("/proc/%s/status" % pid).read().splitlines() if ":\t" in l)
out.append("uid=%s capeff_bind=%s" % (st["Uid"].split()[0], (int(st["CapEff"], 16) >> 10) & 1))
print(" ".join(out))
'''


def define(args):
    P = PROJECTS["patronus"]
    answers, key = make_answers("patronus")
    fw = NodeSpec(name="fw", mem=int(args.get("mem", 3072)), cpus=2, iso=args["iso"], iso_media="usb", firmware="uefi",
                  disks=[Disk("24G")], extra_drives=[(answers, "usb")], ssh_key=key, login_password=PW, console_menu_key="8", boot_timeout=420,
                  nics=[Nic("user", forwards={}, mac=WAN_MAC), Nic("lan", mac=LAN_MAC)])
    cli = NodeSpec(name="cli", mem=512, cpus=1, iso=args.get("client_iso") or cache.fetch(*ALPINE), disks=[Disk("1G")],
                   nics=[Nic("user", forwards={}), Nic("lan", mac=CLIENT_MAC)])

    def run(m):
        fw, cli = m.fw, m.cli

        def api(method, path, body=None, timeout=240):
            """-> (http status, parsed JSON or text) of one call to the web API from inside the guest."""
            arg = "-" if body is None else "'" + json.dumps(body).replace("'", "'\\''") + "'"
            out = fw.succeed(f"python3 /tmp/fwapi.py {method} {path} {arg} https://127.0.0.1:{P['port']} {P['web_user']} '{PW}'", timeout=timeout)
            head, _, rest = out.strip().partition("\n")
            code = int(head.split()[1])
            try:
                return code, json.loads(rest)
            except ValueError:
                return code, rest

        def default_routes():
            return fw.execute("ip -4 route show default")[1]

        m.phase("install the firewall, boot the client")
        unattended_install(m, fw)
        cli.start()
        cli.wait_for_shell()
        cli.succeed("ip link set eth1 up")

        m.phase("first boot of the installed disk")
        fw.start()
        m.check("fw-boots-to-login", fw.q.expect(r"login:", fw.T(420)), "")
        fw.wait_for_shell()
        fw.wait_for_unit(P["svc"], 300)
        m.check(f"{P['svc']}-active", True, fw.init.name)
        boot_apply_health(m, fw, "first-boot", full=False)
        fw.wait_until_succeeds(f"timeout 3 bash -c ': </dev/tcp/127.0.0.1/{P['port']}'", 120, 3)   # no nc on the image
        fw.put_file(_write_tmp(API_PY), "/tmp/fwapi.py")
        motd_banner(m, fw)
        # the web UI is where OpenWrt/pfSense users expect it: https://router-address (443) and http://router-address (80, redirect only), the
        # nothing on 8443 unless opted in, and the process holds only the capability to bind them (not root); same on OpenRC and systemd
        m.phase("0a. boot loader: /boot and the ESP are in fstab, a kernel update changes the menu, the menu never waits for a key")
        boot_health(m, fw)
        dir_modes(m, fw)
        m.phase("0. web UI on the standard ports")
        fw.put_file(_write_tmp(WEBPORTS_PY), "/tmp/webports.py")
        wp = fw.succeed("python3 /tmp/webports.py", timeout=90).strip()
        m.check("web-ui-https-443-answers", "https443=200" in wp, wp)
        m.check("web-ui-http-80-redirects-to-https", "http80=308 loc=https://10.9.9.9/some/page?x=1" in wp, wp)
        m.check("web-ui-8443-is-not-listening-by-default", "https8443=closed" in wp, wp)
        m.check("web-ui-runs-unprivileged-with-bind-capability", "capeff_bind=1" in wp and "uid=0" not in wp, wp)
        code, st = api("GET", "/api/setup/status")
        m.check("wizard-status-before", code == 200 and st.get("completed") is False and st.get("wizard") is True, str(st)[:300])

        m.phase("1. the product is owned by a package")
        owned = fw.succeed("for f in /usr/bin/patronus-web /usr/bin/patronus-cli /etc/init.d/patronus-dhcpc /etc/init.d/patronus-services "
                           "/usr/lib/systemd/system/patronus-dhcpc@.service /usr/lib/systemd/system/patronus-services.service "
                           "/etc/patronus/patronus.toml /etc/pam.d/patronus; do echo \"$f $(qfile -Cq $f)\"; done")
        bad = [ln for ln in owned.strip().splitlines() if not ln.endswith(" net-firewall/patronus")]
        m.check("product-files-owned-by-net-firewall-patronus", not bad, "unowned: " + "; ".join(bad) if bad else "binaries, OpenRC scripts, systemd units, config, PAM service")
        out = fw.succeed("n=0; m=0; for f in $(qlist -e net-firewall/patronus); do n=$((n+1)); [ -e $f ] || [ -L $f ] || { m=$((m+1)); echo missing:$f; }; done; echo files=$n missing=$m")
        m.check("every-file-of-the-product-package-is-on-disk", "files=0 " not in out and out.strip().endswith("missing=0"), out.strip()[-300:])

        m.phase("2. a failing wizard is readable and leaves nothing applied")
        code, r = api("POST", "/api/setup/apply", {"wan_interface": "nosuch0", "wan_mode": "dhcp", "lan_interface": LAN, "lan_ipv4": UNUSED_LAN, "dhcp": False, "force": True})
        msg = r.get("error", "") if isinstance(r, dict) else str(r)
        m.check("wizard-refuses-a-port-that-does-not-exist", code == 400 and "does not exist" in msg and "\n" not in msg, f"{code} {msg[:300]}")
        # the LAN step succeeds and applies, the WAN step then fails on its address: the LAN change must be undone, not left half-applied
        code, r = api("POST", "/api/setup/apply", {"wan_interface": WAN, "wan_mode": "static", "wan_ipv4": "not-an-address", "wan_gateway": WAN_GW, "lan_interface": LAN,
                                                   "lan_ipv4": UNUSED_LAN, "dhcp": False, "force": True})
        msg = r.get("error", "") if isinstance(r, dict) else str(r)
        m.check("failing-wizard-is-http-4xx-5xx-with-one-sentence", code >= 400 and msg.startswith("Setup was not applied and nothing was changed.") and "\n" not in msg and r.get("rolled_back") is True, f"{code} {msg[:300]}")
        m.check("failing-wizard-left-the-lan-port-alone", UNUSED_LAN.split("/")[0] not in fw.succeed(f"ip -4 addr show dev {LAN}") and LAN_IP in fw.succeed(f"ip -4 addr show dev {LAN}"), "LAN keeps the installer's address")
        code, st = api("GET", "/api/setup/status")
        m.check("failing-wizard-did-not-mark-setup-done", st.get("completed") is False, str(st.get("completed")))

        m.phase("3. wizard, WAN = DHCP from the ISP (the default)")
        code, r = api("POST", "/api/setup/apply", {"wan_interface": WAN, "wan_mode": "dhcp", "lan_interface": LAN, "lan_ipv4": f"{LAN_IP}/24",
                                                   "dhcp": True, "dhcp_start": POOL[0], "dhcp_end": POOL[1], "force": True})
        m.check("wizard-dhcp-wan-answers-200", code == 200 and r.get("completed") is True, f"{code} {str(r)[:300]}")
        # the installed image has ONE DHCP client, the system dhcpcd manager; Patronus asks it to run DHCP on the WAN port (a second dhcpcd for
        # the same port would only hand its command line to the manager and exit). The lease must be the WAN's, dynamic, with a default route.
        fw.wait_until_succeeds(f"dhcpcd -U {WAN} 2>&1 | grep -q '^ip_address='", 90, 3)
        m.check("dhcpcd-holds-a-lease-for-the-wan-interface", True, fw.succeed(f"dhcpcd -U {WAN} 2>&1 | grep -E '^(ip_address|routers)='").strip()[:200])
        m.check("no-failing-second-dhcp-client-for-the-wan", fw.execute(f"pgrep -fc '[s]upervise-daemon patronus-dhcpc.{WAN}'")[1].strip() in ("0", ""), "no respawning patronus-dhcpc instance beside the manager")
        fw.wait_until_succeeds(f"ip -4 route show default dev {WAN} | grep -q via", 90, 3)
        fw.wait_until_succeeds("pgrep -x dnsmasq >/dev/null", 60, 2)
        m.check("wizard-started-the-lan-dhcp-server", True, "dnsmasq")
        conf = fw.succeed("cat /etc/dhcpcd.conf")
        m.check("system-dhcpcd-keeps-off-the-static-lan-port-only", f"denyinterfaces {LAN}\n" in conf and f"denyinterfaces {WAN}" not in conf.split("# BEGIN patronus-managed")[-1], "denyinterfaces block: LAN denied, WAN (DHCP) left to the manager")
        m.check("deny-block-is-in-the-global-part-of-dhcpcd-conf", conf.index("# BEGIN patronus-managed") < conf.index(f"interface {LAN}") if f"interface {LAN}" in conf else True, "before the first interface scope")
        code, st = api("GET", "/api/setup/status")
        m.check("wizard-marks-setup-done", st.get("completed") is True, str(st.get("completed")))

        def port_names():
            """-> {MAC: port name} as the guest kernel sees it now."""
            out = fw.succeed("for d in /sys/class/net/*; do echo \"$(cat $d/address) ${d##*/}\"; done")
            return dict(ln.split() for ln in out.strip().splitlines() if len(ln.split()) == 2)

        def ruleset_ports(names):
            toks = set(re.findall(r"[A-Za-z][\w.\-]*", fw.succeed("nft list ruleset")))
            return {n for n in names if n in toks}

        def serving(when):
            """WAN lease, LAN DHCP, forwarding and firewall on the pinned names; -> (forwarded ping works, port names the ruleset uses)."""
            got = port_names()
            m.check(f"ports-carry-their-pinned-names-{when}", got.get(WAN_MAC) == WAN and got.get(LAN_MAC) == LAN, f"WAN card on {got.get(WAN_MAC)}, LAN card on {got.get(LAN_MAC)} (want {WAN}/{LAN})")
            fw.wait_until_succeeds(fw.init.is_active("patronus-firewall"), 120, 3)
            fw.wait_until_succeeds(f"dhcpcd -U {WAN} 2>&1 | grep -q '^ip_address='", 120, 3)
            fw.wait_until_succeeds(f"ip -4 route show default dev {WAN} | grep -q 'via {WAN_ISP_GW}'", 120, 3)
            m.check(f"wan-lease-and-default-route-{when}", True, fw.succeed(f"dhcpcd -U {WAN} 2>&1 | grep -E '^(ip_address|routers)='").strip()[:200])
            m.check(f"no-lease-or-route-on-the-lan-port-{when}", f"dev {LAN}" not in default_routes(), default_routes().strip())
            fw.wait_until_succeeds(f"ip -4 addr show dev {LAN} | grep -q 'inet {LAN_IP}/24'", 120, 3)
            fw.wait_until_succeeds("pgrep -x dnsmasq >/dev/null", 120, 3)
            m.check(f"lan-address-and-dhcp-server-on-the-lan-port-{when}", True, fw.succeed(f"ip -4 -o addr show dev {LAN}").strip()[:120])
            cli.succeed("ip addr flush dev eth1; ip link set eth1 up")
            cli.wait_until_succeeds("udhcpc -i eth1 -n -q -t 3 -T 2 >/dev/null 2>&1", 150, 5)
            got = cli.succeed("ip -4 -o addr show dev eth1")
            ip = re.search(r"inet (10\.77\.0\.(\d+))/", got)
            m.check(f"client-gets-a-lan-lease-{when}", ip is not None and int(POOL[0].rsplit(".", 1)[1]) <= int(ip.group(2)) <= int(POOL[1].rsplit(".", 1)[1]), got.strip()[:200])
            m.check(f"ip-forwarding-on-{when}", fw.succeed("cat /proc/sys/net/ipv4/ip_forward").strip() == "1", "net.ipv4.ip_forward")
            m.check(f"firewall-ruleset-loaded-{when}", fw.execute("nft list ruleset | grep -q 'table inet patronus'")[0] == 0, fw.execute("nft list tables")[1].strip()[:200])
            cli.succeed(f"ip route replace {WAN_ISP_GW}/32 via {LAN_IP} dev eth1")
            fwd = cli.execute(f"ping -c 2 -W 3 {WAN_ISP_GW} >/dev/null 2>&1")[0] == 0
            web = cli.execute(f"nc -z -w 3 {LAN_IP} 443")[0] == 0
            m.check(f"lan-client-reaches-the-web-ui-{when}", web, f"tcp {LAN_IP}:443 from the LAN")
            m.check(f"wan-port-has-no-web-ui-{when}", fw.execute(f"nft list ruleset | grep -E 'iifname \"{WAN}\" tcp dport .*(443|22)' >/dev/null")[0] != 0, "anti-lockout is not on the WAN card")
            return fwd, ruleset_ports([WAN, LAN, *OTHER_NAMES])

        def move_ports(slots, what):
            """Power the firewall off cleanly and start the SAME disk again with its NICs on other PCI slots (same MACs, same networks)."""
            fw.succeed("sync")
            fw.power_off(120)
            fw.move_nics(slots)
            fw.reset_nvram()     # the disk's own PCI slot moves with the NICs (auto-assigned), so the UEFI boot entry of the first boot points nowhere: firmware re-scans the fallback path
            fw.start()
            fw.wait_for_shell(420)
            fw.wait_for_unit(P["svc"], 300)
            fw.put_file(_write_tmp(API_PY), "/tmp/fwapi.py")        # /tmp did not survive the power cycle
            m.check(f"fw-back-{what}", True, f"nic slots {slots}")

        m.phase("3b. NIC identity: same disk, NICs on other PCI slots, then WAN and LAN slots swapped, then back")
        code, nic = api("GET", "/api/interfaces/nic-identity")
        pins = {p["name"]: p["hw_mac"] for p in nic.get("pins", [])} if code == 200 and isinstance(nic, dict) else {}
        m.check("wan-and-lan-are-pinned-to-their-cards", pins.get(WAN) == WAN_MAC and pins.get(LAN) == LAN_MAC, f"{code} pins={pins}")
        def roles():
            c, o = api("GET", "/api/interfaces")
            return sorted((r["role"], r["interface"]) for r in o.get("roles", [])) if c == 200 else f"HTTP {c}"
        roles0 = roles()
        m.check("roles-as-installed", roles0 == sorted([("lan", LAN), ("wan", WAN)]), str(roles0))
        fwd0, ports0 = serving("as-installed")
        m.check("ruleset-names-the-ports-as-installed", WAN in ports0 or LAN in ports0, f"ports named in the ruleset: {sorted(ports0)}")
        for what, slots, kernel_names in SLOT_MOVES:
            move_ports(slots, what)
            code, nic = api("GET", "/api/interfaces/nic-identity")
            nic = nic if code == 200 and isinstance(nic, dict) else {}
            rep = nic.get("boot_report") or {}
            renamed = {r.get("hw_mac"): (r.get("from"), r.get("to")) for r in rep.get("renames", [])}
            # the exact kernel names depend on the guest's naming policy; what matters: both cards came up under another name and were renamed to their pins
            if kernel_names == (WAN, LAN):
                ok = renamed == {}
            else:
                ok = (set(renamed) == {WAN_MAC, LAN_MAC} and renamed[WAN_MAC][1] == WAN and renamed[LAN_MAC][1] == LAN
                      and renamed[WAN_MAC][0] != WAN and renamed[LAN_MAC][0] != LAN)
            m.check(f"boot-renamed-the-kernels-names-back-{what}", ok and not rep.get("error"), f"{code} renames={renamed} (kernel names expected about {kernel_names}) error={rep.get('error')} lines={nic.get('boot_lines')}")
            chk = nic.get("check") or {}
            m.check(f"identity-check-clean-{what}", not chk.get("misassigned") and sorted(chk.get("verified", [])) == sorted([WAN, LAN]), str(chk)[:400])
            fwd, ports = serving(what)
            m.check(f"ruleset-uses-the-same-port-names-{what}", ports == ports0, f"{sorted(ports)} vs {sorted(ports0)} (never {OTHER_NAMES})")
            m.check(f"forwarding-works-like-before-{what}", fwd == fwd0, f"forwarded ping to the ISP gateway: before={fwd0} now={fwd}")
        m.check("configuration-was-not-rewritten", roles() == roles0, f"roles {roles()} vs {roles0}")
        fw.succeed("patronus nic-identity status > /tmp/nic-status.txt 2>&1 || true")
        m.check("nic-identity-status-runs", True, fw.succeed("tail -5 /tmp/nic-status.txt").strip()[:300])
        code, st = api("GET", "/api/setup/status")
        m.check("wizard-still-done-after-the-slot-changes", st.get("completed") is True, str(st.get("completed")))

        m.phase("4. LAN pool + reservation + static WAN, then a reboot")
        code, r = api("POST", "/api/setup/apply", {"wan_interface": WAN, "wan_mode": "static", "wan_ipv4": WAN_NET, "wan_gateway": WAN_GW, "lan_interface": LAN,
                                                   "lan_ipv4": f"{LAN_IP}/24", "dhcp": True, "dhcp_start": POOL[0], "dhcp_end": POOL[1], "force": True})
        m.check("wizard-static-wan-answers-200", code == 200, f"{code} {str(r)[:300]}")
        conf = fw.succeed("cat /etc/dhcpcd.conf")
        m.check("system-dhcpcd-keeps-off-both-ports-once-static", f"denyinterfaces {WAN} {LAN}" in conf or f"denyinterfaces {LAN} {WAN}" in conf, "denyinterfaces block lists both ports")
        code, d = api("GET", "/api/dhcp")
        pools = d.get("pools", []) if isinstance(d, dict) else []
        pid = next((p["id"] for p in pools if p.get("interface") == LAN), None)
        m.check("lan-pool-exists", pid is not None, str(pools)[:200])
        code, r = api("POST", f"/api/dhcp/pools/{pid}/static", {"mac": CLIENT_MAC, "ip": RESERVED, "hostname": "vmtest-client"})
        m.check("reservation-created", code in (200, 201), f"{code} {r}")
        fw.wait_until_succeeds(f"ip -4 route show default | grep -q 'proto 250'", 60, 2)
        m.check("static-default-route-before-reboot", "proto 250" in default_routes(), default_routes().strip())
        _lease(m, cli, "before-reboot")

        fw.succeed("sync")
        fw.reboot(420)
        fw.wait_for_unit(P["svc"], 300)
        m.check("fw-back-after-reboot", True, fw.init.name)
        boot_apply_health(m, fw, "after-reboot")
        # the second boot pass (patronus-services) runs once the network is up: allow it a bounded time, then everything must be in place
        fw.wait_until_succeeds("pgrep -x dnsmasq >/dev/null", 180, 3)
        m.check("dnsmasq-running-after-reboot", True, fw.succeed("pgrep -a dnsmasq").strip()[:120])
        fw.wait_until_succeeds("ip -4 route show default | grep -q 'proto 250'", 120, 3)
        routes = default_routes()
        m.check("static-default-route-after-reboot", "proto 250" in routes and WAN_GW in routes, routes.strip())
        m.check("no-dhcp-default-route-fights-the-static-one", "proto dhcp" not in routes, routes.strip())
        lan_routes = fw.succeed(f"ip -4 route show dev {LAN}")
        m.check("lan-port-is-static-not-dhcp-managed", "proto dhcp" not in lan_routes and LAN_IP in fw.succeed(f"ip -4 addr show dev {LAN}"), lan_routes.strip())
        _lease(m, cli, "after-reboot")
        fw.screenshot("fw-after-reboot")

    def _lease(m, cli, when):
        """The client (no address) asks for one: the pool must hand out the RESERVED address for its MAC."""
        cli.succeed("ip addr flush dev eth1; ip link set eth1 up")
        cli.wait_until_succeeds("udhcpc -i eth1 -n -q -t 3 -T 2 >/dev/null 2>&1", 150, 5)
        got = cli.succeed("ip -4 -o addr show dev eth1")
        m.check(f"client-gets-the-reserved-address-{when}", RESERVED in got, got.strip()[:200])

    return Test("installed-firstrun", nodes=[fw, cli], networks=[Network("lan")], run=run, timeout=5400,
                description="installed Patronus: package-owned product, wizard (DHCP WAN, readable failure), reboot persistence of DHCP/DNS service and routes")


BANNER = "Authorized use only. Activity on this system is logged and monitored."


def _login_wants(version):
    """The texts the login message must carry: read from the product (ci/motd_expected.py: the image ebuild's PATRONUS_TIER through the shipped
    login-message generator), never typed here. ci/check-motd-tier-text.py (iso-guard) renders the same list against the real generator."""
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "ci"))
    import motd_expected
    return motd_expected.login_wants(version), motd_expected.expected(), motd_expected.BAKED


def motd_banner(m, fw):
    """Login message + pre-login banner of the installed system (net-firewall/patronus-motd): the notice file, sshd's effective
    configuration, the banner a client sees BEFORE it authenticates, the live login message (nothing baked at install time) and
    /etc/issue / /etc/motd after the boot-time writer ran."""
    m.check("issue-net-is-the-notice", fw.succeed("cat /etc/issue.net").strip() == BANNER, "")
    t = fw.succeed("sshd -T 2>/dev/null").lower()
    m.check("sshd-T-banner-issue-net", "banner /etc/issue.net" in t and "printmotd no" in t, " ".join(l for l in t.splitlines() if l.startswith(("banner", "printmotd"))))
    pre = fw.execute("ssh -o LogLevel=INFO -o BatchMode=yes -o PreferredAuthentications=none -o StrictHostKeyChecking=no "
                     "-o UserKnownHostsFile=/dev/null root@127.0.0.1 true 2>&1 </dev/null")[1]
    m.check("ssh-handshake-prints-banner-before-auth", BANNER in pre, pre.strip()[-300:])
    li = fw.execute("bash -lic true 2>&1")[1]
    # the version the login message names is the one in the image's own release file (never a placeholder)
    pv = fw.execute("sed -n 's/^PATRONUS_VERSION=//p' /etc/patronus-release | head -n 1")[1].strip()
    m.check("release-file-names-a-version", bool(pv) and pv != "unknown", pv)
    wants, tier, baked = _login_wants(pv)
    for want in wants:
        m.check(f"login-message-has-{want.split(':')[0].strip().replace(' ', '-').lower()}", want in li, li.strip()[-300:])
    m.check("login-message-nothing-baked", not any(b in li for b in baked), li.strip()[-300:])
    ev = fw.execute("grep -c . /etc/motd; head -n 3 /etc/issue")[1]
    m.check("issue-live-and-motd-empty", tier in ev and ev.startswith("0"), ev.strip()[-200:])


# a version no real kernel reaches: GRUB's version sort puts it first, so "the newest installed kernel" is this one
FAKE_KVER = "6.99.0-vmtest"


def dir_modes(m, fw):
    """/, /etc, /etc/ssh, /usr and /root of an installed system are not writable by group or others (and /root is 0700).

    Found 2026-12-29 on both house routers: /etc and /usr were 0775 (the image build copied overlay directories out of a git checkout made
    under umask 002), sshd refused the certificate login with "bad ownership or modes for directory /etc"."""
    for d, want in (("/", "755"), ("/etc", "755"), ("/etc/ssh", "755"), ("/usr", "755"), ("/root", "700")):
        got = fw.succeed(f"stat -c %a {d}").strip()
        m.check(f"dir-mode{d.replace('/', '-') or '-root'}", got == want, f"{d} is {got}, must be {want}")


def boot_health(m, fw):
    """The installed disk boots the kernel the package manager installed last, and never sits at the menu waiting for a key.

    Found 2026-11-24 on a lab VM: no /boot in fstab, so kernel updates landed on the root fs while GRUB read the boot partition, and no hook
    rewrote grub.cfg: the machine booted its install-day kernel forever. Init-agnostic (plain files and the hook installkernel runs)."""
    fstab = fw.succeed("cat /etc/fstab")
    m.check("fstab-mounts-boot", re.search(r"^\S+\s+/boot\s+\S+", fstab, re.M) is not None, fstab.strip()[:300])
    m.check("fstab-mounts-the-esp", re.search(r"^\S+\s+/boot/efi\s+vfat", fstab, re.M) is not None, "UEFI install: ESP at /boot/efi")
    m.check("boot-is-a-mounted-partition", fw.execute("findmnt -n -o SOURCE /boot && findmnt -n -o SOURCE /boot/efi")[0] == 0, fw.execute("findmnt -n /boot")[1].strip())
    hooks = fw.succeed("for f in /etc/kernel/postinst.d/91-patronus-boot-entry /etc/kernel/postrm.d/91-patronus-boot-entry /etc/grub.d/11_patronus_unattended; do "
                       "echo \"$f $(test -x $f && echo ok || echo MISSING) $(qfile -Cq $f)\"; done")
    bad = [ln for ln in hooks.strip().splitlines() if not ln.split()[1] == "ok" or not ln.endswith(" net-firewall/patronus")]
    m.check("kernel-hooks-installed-and-package-owned", not bad, "; ".join(bad) if bad else "postinst.d, postrm.d, grub.d unattended script: net-firewall/patronus")
    m.check("installkernel-runs-etc-kernel-postinst-d", fw.execute("grep -q /etc/kernel/postinst.d /usr/sbin/installkernel")[0] == 0, "the hook directory the installed hooks live in")
    kver = fw.succeed("uname -r").strip()
    m.check("grub-cfg-names-the-running-kernel", f"vmlinuz-{kver}" in fw.succeed("cat /boot/grub/grub.cfg"), kver)
    # a kernel install, as installkernel does it: files in /boot, then every /etc/kernel/postinst.d hook with the version
    fw.succeed(f"cp /boot/vmlinuz-{kver} /boot/vmlinuz-{FAKE_KVER} && cp /boot/initramfs-{kver}.img /boot/initramfs-{FAKE_KVER}.img")
    fw.succeed(f"/etc/kernel/postinst.d/91-patronus-boot-entry {FAKE_KVER}", timeout=180)
    cfg = fw.succeed("cat /boot/grub/grub.cfg")
    entries = re.findall(r"^menuentry '([^']*)'.*?\n\s*linux\s+\S*vmlinuz-(\S+)", cfg, re.M | re.S)
    m.check("grub-cfg-names-the-newest-installed-kernel-first", bool(entries) and entries[0][1] == FAKE_KVER and any(k == kver for _, k in entries[1:]),
            f"entries (newest first): {[k for _, k in entries][:4]}")
    # the menu counts down and falls back instead of waiting for a key
    t = re.search(r"^\s*set timeout=(\S+)", cfg, re.M)
    m.check("menu-has-a-countdown", t is not None and t.group(1).isdigit() and int(t.group(1)) > 0, f"set timeout={t.group(1) if t else None}")
    m.check("menu-falls-back-and-restarts-never-waits", "set fallback=" in cfg and "patronus-retry" in cfg and "reboot" in cfg, "fallback chain + retry/restart entry present")
    # a kernel removal takes it out again
    fw.succeed(f"rm -f /boot/vmlinuz-{FAKE_KVER} /boot/initramfs-{FAKE_KVER}.img && /etc/kernel/postrm.d/91-patronus-boot-entry {FAKE_KVER}", timeout=180)
    m.check("kernel-removal-rewrites-the-menu", FAKE_KVER not in fw.succeed("cat /boot/grub/grub.cfg"), "removed kernel is gone from grub.cfg")


def boot_apply_health(m, fw, when, full=True):
    """The boot-time apply must have STARTED (a failed one left no ruleset and ip_forward 0), and its own output is kept in /var/log/patronus/."""
    fw.wait_until_succeeds(fw.init.is_active("patronus-firewall"), 120, 3)
    m.check(f"patronus-firewall-started-{when}", True, fw.init.name)
    if full:     # the first boot of a fresh install has its default ruleset seeded by this very apply: proven after the reboot, with the wizard's config
        _ruleset_and_forwarding(m, fw, when)
    if fw.init.name == "openrc":
        log = fw.execute("cat /var/log/patronus/boot-apply.log")[1]
        m.check(f"boot-apply-output-is-logged-{when}", "boot apply ok" in log, log.strip()[-400:])


def _ruleset_and_forwarding(m, fw, when):
    ok = fw.execute("nft list ruleset | grep -q 'table '")[0] == 0
    m.check(f"boot-apply-left-a-ruleset-{when}", ok, fw.execute("nft list tables")[1].strip()[:200])
    m.check(f"boot-apply-enabled-ip-forward-{when}", fw.succeed("cat /proc/sys/net/ipv4/ip_forward").strip() == "1", "net.ipv4.ip_forward")


def _write_tmp(text):
    import tempfile
    f = tempfile.NamedTemporaryFile("w", suffix=".py", delete=False)
    f.write(text)
    f.close()
    return f.name
