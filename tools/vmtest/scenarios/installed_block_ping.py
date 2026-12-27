"""A user's "block ping" rule works on an installed Patronus (OpenRC and systemd, one script), on the product of THIS commit, for IPv4 AND IPv6.

 fw  = Patronus installed from the published ISO, then the product built from this commit put on top (vmtest/payload.py)
 cli = Alpine live on the LAN (10.77.0.2/24, fd77::2/64); the firewall has 10.77.0.1 and fd77::1

Before 1744a464/c81204dd a blanket "accept ICMP" stood AHEAD of the user's rules; after it an ICMP rule without an address family still
only matched IPv4 (nft `icmp`), while the page said "IPv4 + IPv6" (vmtest run 63925: ping-v4-blocked, then `ping -6` still answered). Proven here:
 0. BEFORE the update (the published product): the owner has an ICMP drop rule without a family (what the page made then: IPv4 only in effect)
 1. after the update: that rule keeps its meaning (IPv4 only: v4 ping stopped, v6 ping answers), the list says "IPv4 only" and offers "Also IPv6"
 2. the offer taken (family any): v6 ping stops too; neighbour discovery survives (a fresh IPv6 connection works), the web port and the API answer
 3. a NEW rule made like the page makes it (protocol ICMP, family "any" = the default, type any): IPv4 and IPv6 ping blocked from ONE rule
 4. the same with the plain name "ping" (echo request): both families; the ICMP type survives an edit
 5. TCP without addresses and family: one rule, both families
 6. rules removed: ping answers again on both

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
# what the page sends for "block ping" with nothing else chosen: family "any" (its default), type "any"
def _rule(name, **kw):
    r = {"name": name, "chain": "input", "action": "drop", "interface": "@lan", "protocol": "icmp", "ip_version": "any", "icmp_type": "any",
         "source": "any", "destination": "any", "port": "any", "description": name, "enabled": True}
    r.update(kw)
    return r


# the same rule as the PUBLISHED (old) product took it: no family, no type key at all
OLD = {"name": "vmt-old-ping", "chain": "input", "action": "drop", "interface": "@lan", "protocol": "icmp",
       "source": "any", "destination": "any", "port": "any", "description": "vmt-old-ping", "enabled": True}
NEW = _rule("vmt-block-ping")
TCP_PORT = 8999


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
        web6 = f"nc -z -w 3 {FW6} 22"      # sshd listens on :: (the web service may only listen on IPv4); the LAN anti-lockout opens 22 for both families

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

        def rules():
            code, out = api("GET", "/firewall/rules")
            try:
                return {r["name"]: r for r in json.loads(out.strip().splitlines()[0])}
            except (ValueError, IndexError, TypeError, KeyError):
                return {}

        def create(rule):
            code, out = api("POST", "/firewall/rules", rule)
            m.check("created-" + rule["name"], code == 201, f"HTTP {code} {out[:160]!r}")
            try:
                return json.loads(out.strip().splitlines()[0]).get("id")
            except (ValueError, IndexError, AttributeError):
                return rules().get(rule["name"], {}).get("id")

        def delete(rid, what):
            code, out = api("DELETE", f"/firewall/rules/{rid}")
            m.check("deleted-" + what, code in (200, 204), f"HTTP {code} {out[:100]!r}")

        def login():
            fw_.wait_until(lambda: api("POST", "/auth/login", {"username": P["web_user"], "password": PW})[0] == 200, 300, 5, "web login")

        def nd_survives():
            # a FRESH neighbour table: the client must discover the firewall again (neighbour solicitation/advertisement = ICMPv6)
            cli_.succeed("ip -6 neigh flush dev eth1; sleep 1")
            _, diag = fw_.execute("ss -ltn | grep -E ':(22|%s) ' | tr -s ' ' | cut -c1-60; ip -6 neigh show | cut -c1-90" % P["port"])
            m.note("v6-listeners-and-neighbours", True, " ; ".join(diag.strip().splitlines())[-400:])
            cli_.succeed(web6)

        m.phase("install the firewall (published image), boot the client")
        payload.provision(m, fw_, args, unattended_install)
        cli_.start()
        cli_.wait_for_shell()
        cli_.succeed(f"ip link set eth1 up && ip addr add {CLI4}/24 dev eth1 && ip -6 addr add {CLI6}/64 dev eth1 && sleep 4")

        m.phase("firewall first boot")
        fw_.start()
        m.check("fw-boots-to-login", fw_.q.expect(r"login:", fw_.T(420)), "")
        fw_.wait_for_shell()
        fw_.wait_for_unit(P["svc"], 300)
        m.note("init-system", True, fw_.init.name)

        m.phase("0. before the update: the owner's ICMP drop rule without a family")
        login()
        old_id = create(OLD)
        m.check("old-rule-id", old_id is not None, str(old_id))

        m.phase("update to the product of this commit")
        payload.deploy(m, fw_, args)
        payload.needs(m, args, FIX, "user rules decide ping, an ICMP rule has a family")
        fw_.wait_for_unit("patronus-applyd", 120)
        fw_.succeed("L=$(ip -o link | grep -i 52:54:00:01:00:01 | cut -d: -f2 | tr -d ' '); ip -6 addr add %s/64 dev $L nodad" % FW6)
        cli_.wait_until_succeeds(web, 300, 5)
        login()

        m.phase("1. the old rule keeps its meaning: IPv4 only, shown so, the change offered")
        cli_.wait_until_fails(ping4, 120, 3)
        m.check("ping-v4-still-blocked-after-update", True, "the old rule is in force")
        cli_.wait_until_succeeds(ping6, 60, 3)
        m.check("ping-v6-still-answers-after-update", True, "an old IPv4-only rule did not become stricter/wider by itself")
        old = rules().get(OLD["name"], {})
        m.check("old-rule-shown-as-ipv4-only", old.get("family_display") == "IPv4 only" and old.get("ip_version") == "ipv4", str({k: old.get(k) for k in ("family_display", "ip_version", "can_add_ipv6")}))
        m.check("old-rule-offers-ipv6", old.get("can_add_ipv6") is True, "")

        m.phase("2. the offered change (family: IPv4 + IPv6): ping6 stops too, neighbour discovery survives")
        body = {k: old[k] for k in ("name", "action", "chain", "interface", "protocol", "source", "destination", "port", "description", "enabled")}
        code, out = api("PUT", f"/firewall/rules/{old['id']}", dict(body, ip_version="any", icmp_type="any"))
        m.check("old-rule-widened-by-the-owner", code == 200, f"HTTP {code} {out[:160]!r}")
        cli_.wait_until_fails(ping6, 60, 3)
        cli_.fail(ping4)
        m.check("ping-v4-and-v6-blocked-by-the-edited-rule", True, "")
        nd_survives()
        m.check("neighbour-discovery-kept", True, f"fresh ND, then [{FW6}]:22 answers")
        cli_.succeed(web)
        code, _ = api("GET", "/firewall/rules")
        m.check("api-still-answers", code == 200, f"HTTP {code}")
        delete(old["id"], "old")
        cli_.wait_until_succeeds(ping4, 120, 3)
        cli_.wait_until_succeeds(ping6, 120, 3)
        m.check("ping-answers-again", True, "both families")

        m.phase("3. a new rule as the page makes it: ONE rule blocks both families")
        rid = create(NEW)
        new = rules().get(NEW["name"], {})
        m.check("new-rule-both-families", new.get("family_display") == "IPv4 + IPv6" and new.get("can_add_ipv6") is False, str(new.get("family_display")))
        _, chain = fw_.execute("nft -a list chain inet patronus input | grep -n -E 'icmp|vmt-block-ping' | cut -c1-150")
        m.note("input-chain-with-rule", True, " ; ".join(chain.strip().splitlines())[-900:])
        cli_.wait_until_fails(ping4, 60, 2)
        cli_.wait_until_fails(ping6, 60, 2)
        m.check("ping-v4-blocked", True, "")
        m.check("ping-v6-blocked", True, "one rule, no family chosen")
        nd_survives()
        m.check("neighbour-discovery-kept-by-the-new-rule", True, "")
        cli_.succeed(web)

        m.phase("4. the plain name 'ping': both families, kept by an edit")
        code, out = api("PUT", f"/firewall/rules/{rid}", dict(NEW, icmp_type="ping"))
        m.check("type-ping-saved", code == 200, f"HTTP {code} {out[:160]!r}")
        m.check("type-ping-listed", rules().get(NEW["name"], {}).get("icmp_type") == "ping", "")
        _, chain = fw_.execute("nft -a list chain inet patronus input | grep -n -E 'echo-request' | cut -c1-150")
        m.note("input-chain-echo-request", True, " ; ".join(chain.strip().splitlines())[-900:])
        cli_.wait_until_fails(ping4, 60, 2)
        cli_.wait_until_fails(ping6, 60, 2)
        m.check("ping-blocked-both-families-by-name", True, "")
        nd_survives()
        # a bad name is refused, not widened
        code, out = api("PUT", f"/firewall/rules/{rid}", dict(NEW, icmp_type="neighbour-advert"))
        m.check("unknown-icmp-type-refused", code == 400, f"HTTP {code} {out[:120]!r}")
        delete(rid, "block-ping")
        cli_.wait_until_succeeds(ping4, 120, 3)
        cli_.wait_until_succeeds(ping6, 120, 3)
        m.check("ping-answers-after", True, "both families")

        m.phase("5. TCP without addresses and family covers both families")
        t4, t6 = f"nc -z -w 3 {FW4} {TCP_PORT}", f"nc -z -w 3 {FW6} {TCP_PORT}"
        fw_.succeed(f"nohup python3 -m http.server {TCP_PORT} --bind :: >/tmp/vmt-http.log 2>&1 &")
        cli_.wait_until_succeeds(t4, 60, 2)
        cli_.wait_until_succeeds(t6, 60, 2)
        m.check("tcp-port-open-on-v4-and-v6-before", True, str(TCP_PORT))
        rid = create(_rule("vmt-tcp-both", protocol="tcp", icmp_type=None, port=str(TCP_PORT)))
        cli_.wait_until_fails(t4, 60, 2)
        cli_.wait_until_fails(t6, 60, 2)
        m.check("one-tcp-rule-blocks-v4-and-v6", True, str(TCP_PORT))
        delete(rid, "tcp")
        cli_.wait_until_succeeds(t4, 60, 2)
        cli_.wait_until_succeeds(t6, 60, 2)
        m.check("tcp-open-again-on-both", True, "")
        fw_.succeed("pkill -f '[h]ttp.server %d' || true" % TCP_PORT)
        fw_.fail("nft list ruleset | grep -F vmt- >/dev/null")
        m.check("rules-gone-from-nft", True, "")

    return Test("installed-block-ping", nodes=[fw, cli], networks=[Network("lan")], run=run, timeout=4800,
                description="ICMP rules have a family (default both): a ping block works for IPv4 and IPv6, an old IPv4-only rule keeps its meaning on update, discovery is never blocked")
