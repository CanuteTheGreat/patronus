"""FQDN host aliases on an installed Patronus image (OpenRC and systemd, one script).

 fw  = Patronus installed from the ISO by the unattended installer, WAN = QEMU user net, LAN = hub `lan` (10.77.0.1/24)
 cli = Alpine live, LAN = hub `lan` (10.77.0.2/24)

A host alias lists a NAME that the router's own resolver (unbound, local-data from the DNS host overrides) controls. A firewall rule
drops ICMP from `$alias` on the LAN. What is proven on the shipped image:
 1. the API accepts a host name (and refuses a wildcard / a bad name) and the alias fills its nft set from unbound
 2. the rule really blocks the LAN client while the name points at the client, and the API shows the resolved address + last refresh
 3. the name is moved to another address in unbound: the nft set follows within the refresh interval (no ruleset reload: a rule
    counter survives) and the client is let through again
 4. a failing lookup (resolver unreachable, and an empty answer) keeps the last good set, the client stays blocked, the API says why
 5. after a power cut the set is back from the stored answer and the client is still blocked; fixing the resolver and moving the name
    changes the set again

    python3 -m vmtest run scenarios/installed_fqdn_alias.py --arg iso=patronus-server-openrc-...iso
    ... --arg plain_ip=1   debug mode: literal addresses instead of names (works on an ISO without the feature)
"""
import json
import os
import shlex
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from vmtest import Disk, Network, Nic, NodeSpec, Test, cache  # noqa: E402
from vmtest import payload  # noqa: E402
from vmtest.recipes import PROJECTS, PW, make_answers, unattended_install  # noqa: E402

ALPINE = ("https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/x86_64/alpine-virt-3.24.4-x86_64.iso",
          "157d353f8e54252cad2d9812a0d56bb7fa2231fc154a110e1d180d7480ef8b4f")
FW = "10.77.0.1"
CLI = "10.77.0.2"
OTHER = "10.77.0.99"
HOST, DOMAIN = "cam", "vmt.example"
FQDN = f"{HOST}.{DOMAIN}"
SET = "alias_vmtcam_v4"
BLOCK = {"name": "vmt-fqdn-block", "chain": "input", "action": "drop", "interface": "@lan", "protocol": "icmp",
         "source": "$vmtcam", "destination": "any", "port": "any", "description": "vmt-fqdn-block", "enabled": True}


def define(args):
    P = PROJECTS["patronus"]
    plain = bool(args.get("plain_ip"))
    answers, key = make_answers("patronus")
    fw = NodeSpec(name="fw", mem=int(args.get("mem", 3072)), cpus=2, iso=args.get("iso"), iso_media="usb", firmware="uefi",
                  disks=payload.disks(args, [Disk("24G")]), extra_drives=[(answers, "usb")], ssh_key=key, login_password=PW, console_menu_key="8",
                  boot_timeout=420, nics=[Nic("user", forwards={}, mac="52:54:00:01:00:00"), Nic("lan", mac="52:54:00:01:00:01")])
    cli = NodeSpec(name="cli", mem=512, cpus=1, iso=args.get("client_iso") or cache.fetch(*ALPINE), disks=[Disk("1G")],
                   nics=[Nic("user", forwards={}), Nic("lan", mac="52:54:00:02:00:01")])

    def run(m):
        fw_, cli_ = m.fw, m.cli
        ping = f"ping -c1 -W2 {FW}"

        def api(method, path, body=None):
            c = ["curl", "-sk", "-m", "40", "-b", "/tmp/vmt.jar", "-c", "/tmp/vmt.jar", "-X", method,
                 "-H", "content-type: application/json", "-o", "/tmp/vmt.out", "-w", "%{http_code}"]
            if body is not None:
                c += ["-d", json.dumps(body)]
            c.append(f"https://127.0.0.1:{P['port']}/api{path}")
            code = fw_.succeed(" ".join(shlex.quote(x) for x in c), timeout=90).strip().splitlines()[-1]
            out = fw_.succeed("cat /tmp/vmt.out; echo", timeout=30)
            try:
                return int(code), out
            except ValueError:
                return 0, out

        def jget(path):
            code, out = api("GET", path)
            return json.loads(out.strip().splitlines()[0]) if code == 200 else {}

        def login():
            fw_.wait_until(lambda: api("POST", "/auth/login", {"username": P["web_user"], "password": PW})[0] == 200, 300, 5, "web login")

        def nft_set():
            _, o = fw_.execute(f"nft list set inet patronus {SET} 2>&1")
            return o

        def alias():
            return jget("/firewall/aliases/vmtcam")

        def resolved():
            r = alias().get("resolved") or []
            return r[0] if r else {}

        def set_name(addr):
            """Point cam.vmt.example at addr in the router's own DNS (a host override), replacing the old one."""
            if plain:
                return
            ov = jget("/dns")
            for h in ov.get("hosts", []):
                if h.get("hostname") == HOST:
                    api("DELETE", f"/dns/hosts/{h['id']}")
            if addr:
                code, out = api("POST", "/dns/hosts", {"hostname": HOST, "domain": DOMAIN, "address": addr})
                m.check(f"dns-record-{addr}", code in (200, 201), f"HTTP {code} {out[:120]!r}")

        def set_plain(addr):
            if plain:
                code, out = api("PUT", "/firewall/aliases/vmtcam", {"type": "host", "entries": [addr]})
                m.check(f"alias-entry-{addr}", code == 200, f"HTTP {code} {out[:100]!r}")

        def set_has(addr, timeout=120):
            fw_.wait_until(lambda: addr in nft_set(), timeout, 3, f"{addr} in {SET}")

        def set_lacks(addr, timeout=120):
            fw_.wait_until(lambda: addr not in nft_set() and "does not exist" not in nft_set() and "Error" not in nft_set(), timeout, 3,
                           f"{addr} gone from {SET}")

        m.phase("install the firewall, boot the client")
        payload.provision(m, fw_, args, unattended_install)
        cli_.start()
        cli_.wait_for_shell()
        cli_.succeed(f"ip link set eth1 up && ip addr add {CLI}/24 dev eth1")

        m.phase("firewall first boot")
        fw_.start()
        m.check("fw-boots-to-login", fw_.q.expect(r"login:", fw_.T(420)), "")
        fw_.wait_for_shell()
        fw_.wait_for_unit(P["svc"], 300)
        fw_.wait_for_unit("patronus-applyd", 120)
        payload.deploy(m, fw_, args)      # base_disk + payload_dir: the changed binaries on the installed daily image, as an update puts them
        payload.needs(m, args, "1ac06b48d", "FQDN host aliases (PUT /firewall/fqdn)")     # the product must contain the feature: red with that sentence, not an HTTP 404
        fw_.wait_until_succeeds(f"timeout 3 bash -c ': </dev/tcp/127.0.0.1/{P['port']}'", 120, 3)
        cli_.wait_until_succeeds(ping, 240, 3)
        login()
        m.note("init-system", True, fw_.init.name)

        m.phase("1. a host name is accepted; a wildcard is not")
        for bad in ("*.vmt.example", "localhost", "bad_name.vmt.example"):
            code, out = api("POST", "/firewall/aliases", {"name": "vmtbad", "type": "host", "entries": [bad]})
            m.check(f"refuses-{bad}", code == 400, f"HTTP {code} {out[:140]!r}")
        # the router's own resolver controls the name (host override -> unbound local-data); short refresh bounds for the test
        code, out = api("PUT", "/firewall/fqdn", {"min_secs": 10, "max_secs": 20, "resolvers": []})
        m.check("fqdn-settings-saved", code == 200 or plain, f"HTTP {code} {out[:120]!r}")
        set_name(CLI)
        code, out = api("POST", "/firewall/aliases", {"name": "vmtcam", "type": "host", "entries": [CLI if plain else FQDN.upper()]})
        m.check("alias-with-host-name-accepted", code == 201, f"HTTP {code} {out[:200]!r}")
        a = alias()
        m.check("name-stored-normalised", a.get("entries") == [CLI if plain else FQDN], str(a)[:200])
        set_has(CLI, 150)
        r = resolved()
        m.check("api-shows-resolved-address", plain or (r.get("addrs") == [CLI] and r.get("last_ok")), json.dumps(r)[:240])

        m.phase("2. a rule using the alias really blocks the LAN client")
        code, out = api("POST", "/firewall/rules", BLOCK)
        m.check("rule-with-alias-created", code == 201, f"HTTP {code} {out[:160]!r}")
        _, dbg = fw_.execute(f"nft -a list chain inet patronus input | cut -c1-160; nft list set inet patronus {SET}")
        m.note("input-chain-and-set", True, " ; ".join(dbg.strip().splitlines())[-1200:])
        cli_.wait_until_fails(ping, 60, 2)
        cli_.fail(ping)
        cli_.succeed(f"nc -z -w 3 {FW} {P['port']}")
        m.check("client-blocked-by-name", True, "ping to the firewall fails, the UI port stays open (anti-lockout)")
        # a counter-less marker that proves no reload happens later: the ruleset handle of the rule
        _, h1 = fw_.execute("nft -a list chain inet patronus input | grep vmt-fqdn-block | grep -o 'handle [0-9]*' | head -1")
        m.check("rule-in-nft", h1.strip().startswith("handle"), h1.strip())

        m.phase("3. the name moves in the router's DNS: the set follows within the interval, the client is let through")
        set_name(OTHER)
        set_plain(OTHER)
        t0 = time.time()
        set_has(OTHER, 120)
        set_lacks(CLI, 60)
        m.check("set-follows-the-name", True, f"{FQDN} -> {OTHER} in the nft set after {int(time.time() - t0)} s")
        cli_.wait_until_succeeds(ping, 30, 2)
        m.check("client-let-through-after-change", True, "ping works again")
        _, h2 = fw_.execute("nft -a list chain inet patronus input | grep vmt-fqdn-block | grep -o 'handle [0-9]*' | head -1")
        m.check("no-ruleset-reload-for-the-change", h1.strip() == h2.strip(), f"rule handle {h1.strip()} -> {h2.strip()}")

        m.phase("4. a failing lookup keeps the last good answer")
        set_name(CLI)
        set_plain(CLI)
        set_has(CLI, 120)
        cli_.wait_until_fails(ping, 60, 2)
        if not plain:
            # (a) the resolver cannot be reached: an unused local port refuses the query
            code, out = api("PUT", "/firewall/fqdn", {"min_secs": 10, "max_secs": 20, "resolvers": ["127.0.0.1:9"]})
            m.check("resolver-broken", code == 200, f"HTTP {code}")
            fw_.wait_until(lambda: str(resolved().get("status", "")).startswith("error"), 90, 3, "error status")
            m.check("error-status-in-api", "kept the last good" in resolved().get("status", ""), resolved().get("status", ""))
            time.sleep(30)
            m.check("set-keeps-old-address", CLI in nft_set(), nft_set()[-200:])
            cli_.fail(ping)
            m.check("client-still-blocked-while-lookup-fails", True, "ping still fails")
            # (b) resolver back, but the name no longer exists (empty answer): old set stays too
            api("PUT", "/firewall/fqdn", {"min_secs": 10, "max_secs": 20, "resolvers": []})
            set_name(None)
            fw_.wait_until(lambda: str(resolved().get("status", "")).startswith("error"), 90, 3, "error status (no records)")
            time.sleep(30)
            m.check("set-keeps-old-address-on-empty-answer", CLI in nft_set(), nft_set()[-200:])
            cli_.fail(ping)
            m.check("client-still-blocked-without-records", True, resolved().get("status", "")[:160])

        m.phase("5. power cut: the set is rebuilt from the stored answer, then the name can move again")
        fw_.crash()
        cli_.wait_until_fails(f"nc -z -w 3 {FW} {P['port']}", 30, 2)
        fw_.start()
        fw_.wait_for_shell()
        fw_.wait_for_unit(P["svc"], 420)
        fw_.wait_for_unit("patronus-applyd", 120)
        cli_.wait_until_succeeds(f"nc -z -w 3 {FW} {P['port']}", 420, 5)
        login()
        set_has(CLI, 120)
        cli_.fail(ping)
        m.check("blocked-and-set-present-after-power-cut", True, "set holds the stored answer, client still blocked")
        if not plain:
            set_name(OTHER)
            set_has(OTHER, 150)
            cli_.wait_until_succeeds(ping, 60, 2)
            m.check("name-moves-after-reboot", True, f"{FQDN} -> {OTHER}, client let through")
            m.check("last-refresh-in-api", bool(resolved().get("last_ok")), json.dumps(resolved())[:240])
        m.fw.screenshot("fw-fqdn-alias")

    return Test("installed-fqdn-alias", nodes=[fw, cli], networks=[Network("lan")], run=run, timeout=5400,
                description="FQDN host alias: resolved by the router's unbound, rule blocks the LAN client, set follows a DNS change, failed lookup keeps the set")
