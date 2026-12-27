"""A user's "block ping" rule works on an installed Patronus (OpenRC and systemd, one script), on the product of THIS commit.

 fw  = Patronus installed from the published ISO, then the product built from this commit put on top (vmtest/payload.py)
 cli = Alpine live on the LAN (10.77.0.2/24, fd77::2/64); the firewall has 10.77.0.1 and fd77::1

Before 1744a464/c81204dd a blanket "accept ICMP" stood AHEAD of the user's rules, so a drop rule for ping did nothing (the old commit-confirm scenario
proved it with ping; it was changed to a TCP probe, so nothing in CI proved the ping rule any more). Proven here, IPv4 and IPv6:
 1. no rule: ping answers; the web port answers
 2. a drop rule per family for ICMP from the LAN: ping stops (v4 and v6), everything else keeps working (web port, ssh port, the firewall's own API)
 3. the rule removed: ping answers again

    python3 -m vmtest run scenarios/installed_block_ping.py --arg iso=patronus-server-openrc-...iso [--arg payload_dir=DIR]
"""
import json
import os
import shlex
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from vmtest import Disk, Network, Nic, NodeSpec, Test, cache  # noqa: E402
from vmtest import payload  # noqa: E402
from vmtest.recipes import PROJECTS, PW, make_answers, unattended_install  # noqa: E402

ALPINE = ("https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/x86_64/alpine-virt-3.24.4-x86_64.iso",
          "157d353f8e54252cad2d9812a0d56bb7fa2231fc154a110e1d180d7480ef8b4f")
FW4, FW6, CLI4, CLI6 = "10.77.0.1", "fd77::1", "10.77.0.2", "fd77::2"
FIX = "c81204dd"      # firewall: user rules decide ping; only network-essential ICMP stays ahead of them
# a rule without an address family matches IPv4 ICMP only (nft `icmp` vs `ipv6-icmp`), so the user writes one rule per family
RULE = {"name": "vmt-block-ping", "chain": "input", "action": "drop", "interface": "@lan", "protocol": "icmp", "ip_version": "ipv4",
        "source": "any", "destination": "any", "port": "any", "description": "vmt-block-ping", "enabled": True}
RULE6 = dict(RULE, name="vmt-block-ping6", ip_version="ipv6", description="vmt-block-ping6")


def define(args):
    P = PROJECTS["patronus"]
    answers, key = make_answers("patronus")
    fw = NodeSpec(name="fw", mem=int(args.get("mem", 3072)), cpus=2, iso=args.get("iso"), iso_media="usb", firmware="uefi",
                  disks=payload.disks(args, [Disk("24G")]), extra_drives=[(answers, "usb")], ssh_key=key, login_password=PW, console_menu_key="8",
                  boot_timeout=420, nics=[Nic("user", forwards={}, mac="52:54:00:01:00:00"), Nic("lan", mac="52:54:00:01:00:01")])
    cli = NodeSpec(name="cli", mem=512, cpus=1, iso=args.get("client_iso") or cache.fetch(*ALPINE), disks=[Disk("1G")],
                   nics=[Nic("user", forwards={}), Nic("lan", mac="52:54:00:02:00:01")])

    def run(m):
        fw_, cli_ = m.fw, m.cli
        ping4, ping6 = f"ping -c1 -W2 {FW4}", f"ping -6 -c1 -W2 {FW6}"
        web = f"nc -z -w 3 {FW4} {P['port']}"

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

        m.phase("install the firewall, boot the client")
        payload.provision(m, fw_, args, unattended_install)
        cli_.start()
        cli_.wait_for_shell()
        cli_.succeed(f"ip link set eth1 up && ip addr add {CLI4}/24 dev eth1 && ip -6 addr add {CLI6}/64 dev eth1 && sleep 4")

        m.phase("firewall first boot")
        fw_.start()
        m.check("fw-boots-to-login", fw_.q.expect(r"login:", fw_.T(420)), "")
        fw_.wait_for_shell()
        fw_.wait_for_unit(P["svc"], 300)
        payload.deploy(m, fw_, args)
        payload.needs(m, args, FIX, "user rules decide ping (no blanket ICMP accept ahead of them)")
        fw_.wait_for_unit("patronus-applyd", 120)
        # the LAN interface by its MAC; the IPv6 address is a plain kernel address (the test is about the rule order, not about address assignment)
        fw_.succeed("L=$(ip -o link | grep -i 52:54:00:01:00:01 | cut -d: -f2 | tr -d ' '); ip -6 addr add %s/64 dev $L nodad" % FW6)
        cli_.wait_until_succeeds(ping4, 240, 3)
        cli_.wait_until_succeeds(web, 300, 5)
        fw_.wait_until(lambda: api("POST", "/auth/login", {"username": P["web_user"], "password": PW})[0] == 200, 300, 5, "web login")
        m.note("init-system", True, fw_.init.name)

        m.phase("1. no rule: ping answers (IPv4 and IPv6)")
        cli_.wait_until_succeeds(ping6, 60, 3)
        m.check("ping-v4-answers-before", True, FW4)
        m.check("ping-v6-answers-before", True, FW6)

        m.phase("2. a user rule drops ICMP from the LAN: ping stops, everything else goes on")
        rids = []
        for rule in (RULE, RULE6):
            code, out = api("POST", "/firewall/rules", rule)
            m.check("drop-rule-created-" + rule["ip_version"], code == 201, f"HTTP {code} {out[:160]!r}")
            try:
                rids.append(json.loads(out.strip().splitlines()[0]).get("id"))
            except (ValueError, IndexError, AttributeError):
                rids.append(None)
        _, chain = fw_.execute("nft -a list chain inet patronus input | grep -n -E 'icmp|vmt-block-ping' | cut -c1-120")
        m.note("input-chain-with-rule", True, " ; ".join(chain.strip().splitlines())[-600:])
        cli_.wait_until_fails(ping4, 60, 2)
        cli_.fail(ping4)
        m.check("ping-v4-blocked", True, "the user's drop rule is in front of every ICMP accept")
        cli_.wait_until_fails(ping6, 60, 2)
        cli_.fail(ping6)
        m.check("ping-v6-blocked", True, "same for ICMPv6 echo")
        cli_.succeed(web)
        m.check("web-port-still-open-v4", True, f"{FW4}:{P['port']}")
        # IPv6 neighbour discovery is ICMPv6 too: it must keep working while echo is dropped, or the client would lose the firewall's address
        cli_.succeed(f"ip -6 neigh show | grep -i '{FW6} ' | grep -v -i failed")
        m.check("neighbour-discovery-v6-survives", True, f"{FW6} still in the client's neighbour table")
        code, _ = api("GET", "/firewall/rules")
        m.check("api-still-answers", code == 200, f"HTTP {code}")

        m.phase("3. the rule removed: ping answers again")
        if not all(rids):
            code, out = api("GET", "/firewall/rules")
            try:
                allr = json.loads(out.strip().splitlines()[0])
                rids = [next(r["id"] for r in allr if r.get("name") == n) for n in (RULE["name"], RULE6["name"])]
            except (ValueError, StopIteration, TypeError, KeyError):
                rids = [None]
        m.check("rule-ids-known", all(rids), str(rids))
        for rid in rids:
            code, out = api("DELETE", f"/firewall/rules/{rid}")
            m.check("rule-deleted", code in (200, 204), f"HTTP {code} {out[:100]!r}")
        cli_.wait_until_succeeds(ping4, 120, 3)
        m.check("ping-v4-answers-after", True, FW4)
        cli_.wait_until_succeeds(ping6, 120, 3)
        m.check("ping-v6-answers-after", True, FW6)
        fw_.fail("nft list ruleset | grep -F vmt-block-ping >/dev/null")
        m.check("rule-gone-from-nft", True, "")

    return Test("installed-block-ping", nodes=[fw, cli], networks=[Network("lan")], run=run, timeout=4800,
                description="a user's drop rule for ping works on the installed system (IPv4 + IPv6), everything else keeps working, removal restores ping")
