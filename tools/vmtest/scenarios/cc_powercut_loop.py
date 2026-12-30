"""Power cuts while a change is on trial, repeated at different moments (diagnosis of the CI run 68585 miss).

Same VM and helpers as config_commit_confirm.py; each round arms a 1 minute trial, cuts the power after `delay` seconds, boots, and records how long the
client needed to reach the firewall again plus what the box says (boot apply log, applyd log, generations). Never stops at the first miss.

 fw  = Patronus installed from the ISO by the unattended installer, WAN = QEMU user net, LAN = hub `lan` (10.77.0.1/24)
 cli = Alpine live, LAN = hub `lan` (10.77.0.2/24)

A bad change (an input rule that drops ICMP from the LAN to the firewall) is applied "on trial"
(X-Confirm-In). The client really loses access, patronus applyd's own timer reverts the change at the deadline and the access
comes back. The same with the web service restarted while pending, and with a power cut while pending (the box boots into the trial or past it); Confirm keeps a change.
Service control goes through the init-agnostic API (`restart_unit`), so one script runs on the OpenRC and the systemd image.

    python3 -m vmtest run scenarios/config_commit_confirm.py --arg iso=patronus-server-openrc-...iso
    python3 -m vmtest run scenarios/config_commit_confirm.py --arg iso=patronus-server-systemd-...iso

An ISO that predates config generations has no `patronus config generations`: the scenario then records a note and stops
(pass --arg require_generations=1 to make that a failure; CI does, since the published daily ISOs carry the feature: a lane that skips
its real work must not look green).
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
# the risky change: ICMP from the LAN to the firewall is dropped, so the client's ping fails (the anti-lockout ports 22/8443 always stay open)
LOCKOUT = {"name": "vmt-lockout", "chain": "input", "action": "drop", "interface": "@lan", "protocol": "icmp",
           "source": "any", "destination": "any", "port": "any", "description": "vmt-lockout", "enabled": True}


def define(args):
    P = PROJECTS["patronus"]
    answers, key = make_answers("patronus")
    fw = NodeSpec(name="fw", mem=int(args.get("mem", 3072)), cpus=2, iso=args.get("iso"), iso_media="usb", firmware="uefi",
                  disks=payload.disks(args, [Disk("24G")]), extra_drives=[(answers, "usb")], ssh_key=key, login_password=PW, console_menu_key="8",
                  boot_timeout=420, nics=[Nic("user", forwards={}, mac="52:54:00:01:00:00"), Nic("lan", mac="52:54:00:01:00:01")])  # the NICs of the baseline install (pinned names)
    cli = NodeSpec(name="cli", mem=512, cpus=1, iso=args.get("client_iso") or cache.fetch(*ALPINE), disks=[Disk("1G")],
                   nics=[Nic("user", forwards={}), Nic("lan", mac="52:54:00:02:00:01")])

    def run(m):
        fw_, cli_ = m.fw, m.cli
        ping = f"ping -c1 -W2 {FW}"
        web = f"nc -z -w 3 {FW} {P['port']}"

        def api(method, path, body=None, headers=()):
            """Call the web API on the firewall itself (loopback: no firewall rule can cut it) with a session cookie."""
            c = ["curl", "-sk", "-m", "40", "-b", "/tmp/vmt.jar", "-c", "/tmp/vmt.jar", "-X", method,
                 "-H", "content-type: application/json", "-D", "/tmp/vmt.hdr", "-o", "/tmp/vmt.out", "-w", "%{http_code}"]
            for h in headers:
                c += ["-H", h]
            if body is not None:
                c += ["-d", json.dumps(body)]
            c.append(f"https://127.0.0.1:{P['port']}/api{path}")
            code = fw_.succeed(" ".join(shlex.quote(x) for x in c), timeout=90).strip().splitlines()[-1]
            out = fw_.succeed("cat /tmp/vmt.out; echo; grep -i '^x-pending' /tmp/vmt.hdr || true", timeout=30)
            try:
                return int(code), out
            except ValueError:
                return 0, out

        def login():
            code, out = api("POST", "/auth/login", {"username": P["web_user"], "password": PW})
            m.check("web-login", code == 200, f"{P['web_user']} -> {code}")

        def pending():
            code, out = api("GET", "/system/generations/pending")
            return json.loads(out.strip().splitlines()[0]) if code == 200 else {}

        def arm(minutes=1):
            code, out = api("POST", "/firewall/rules", LOCKOUT, headers=[f"X-Confirm-In: {minutes}", "X-Commit-Message: vmtest%20risky%20change"])
            m.check("risky-change-armed", code == 201 and "x-pending-deadline" in out.lower(), f"HTTP {code} {out[:120]!r}")

        def locked_out(what):
            # evidence first: where the rule sits in the input chain (a failing ping then explains itself)
            _, chain = fw_.execute("nft -a list chain inet patronus input | grep -n -E 'icmp|vmt-lockout' | cut -c1-110")
            m.note(f"input-chain-{what}", True, " ; ".join(chain.strip().splitlines())[-450:])
            cli_.wait_until_fails(ping, 45, 2)
            cli_.fail(ping)
            fw_.succeed("nft list ruleset | grep -F vmt-lockout >/dev/null")
            cli_.succeed(web)            # the anti-lockout ports stay open: the client can still reach the UI to confirm
            m.check(f"client-loses-access-{what}", True, "ping to the firewall fails, rule is in nft, UI port still open")

        def diag(what):
            """What the router did while the client waited (a miss is a product fault until proven otherwise): the timer's own log,
            the boot apply, the pending state, the generations, the ruleset. Printed (the CI log keeps it) and saved as guest-diag-*.txt."""
            cmds = {"applyd-log": "tail -n 120 /var/log/patronus/applyd.log 2>&1",
                    "boot-apply-log": "tail -n 80 /var/log/patronus/boot-apply.log 2>&1",
                    "web-log": "tail -n 40 /var/log/patronus/web.log /var/log/patronus/web-error.log 2>&1",
                    "uptime-and-clock": "cat /proc/uptime; date -u +%s",
                    "pending": "sqlite3 /var/lib/patronus/config.db \"select key,value from config_generation_state\" 2>&1 || patronus config generations 2>&1 | tail -n 20",
                    "generations": "patronus config generations 2>&1 | tail -n 25",
                    "ruleset-input": "nft list chain inet patronus input 2>&1 | head -n 60",
                    "services": f"{fw_.init.status_all()} | head -n 60",
                    "processes": "ps -eo pid,etime,stat,args | grep -E 'patronus|nft|dhcpcd|start-stop' | grep -v grep | cut -c1-200"}
            for k, c in cmds.items():
                try:
                    rc, o = fw_.execute(c, 40)
                except Exception as e:   # noqa: BLE001
                    rc, o = -1, f"{e}"
                print(f"==== diag {what} {k} (rc={rc})\n{o[-3500:]}", flush=True)
                try:
                    open(os.path.join(fw_.out, f"guest-diag-{what}-{k}.txt"), "w").write(o)
                except Exception:   # noqa: BLE001
                    pass

        def access_back(what, timeout=240):
            try:
                cli_.wait_until_succeeds(ping, timeout, 3)
            except Exception:
                diag(what)
                raise
            fw_.fail("nft list ruleset | grep -F vmt-lockout >/dev/null")
            m.check(f"access-returns-{what}", True, "ping works again and the rule is gone from nft")

        m.phase("install the firewall, boot the client")
        payload.provision(m, fw_, args, unattended_install)
        cli_.start()
        cli_.wait_for_shell()
        cli_.succeed("ip link set eth1 up && ip addr add 10.77.0.2/24 dev eth1")

        m.phase("firewall first boot")
        fw_.start()
        m.check("fw-boots-to-login", fw_.q.expect(r"login:", fw_.T(420)), "")
        fw_.wait_for_shell()
        fw_.wait_for_unit(P["svc"], 300)
        payload.deploy(m, fw_, args)     # payload_dir: the product built from THIS commit on the installed published image
        fw_.wait_for_unit("patronus-applyd", 120)
        m.check("applyd-active", True, f"{fw_.init.name}: patronus-applyd, the root daemon that owns the revert timer")
        cli_.wait_until_succeeds(ping, 240, 3)
        cli_.wait_until_succeeds(web, 300, 5)
        has, _ = fw_.execute("patronus config generations >/dev/null 2>&1")
        if has != 0:
            (m.check if args.get("require_generations") else m.note)(
                "iso-has-config-generations", False, "this ISO predates config generations: nothing to test")
            return
        m.check("iso-has-config-generations", True, "")
        fw_.wait_until(lambda: api("POST", "/auth/login", {"username": P["web_user"], "password": PW})[0] == 200, 300, 5, "web login")
        login()

        delays = [int(x) for x in str(args.get("delays", "2,6,10,14,18,22,26,30")).split(",")]
        results = []
        for rnd, delay in enumerate(delays, 1):
            m.phase(f"round {rnd}: power cut {delay} s after arming a 1 minute trial")
            fw_.wait_until(lambda: api("POST", "/auth/login", {"username": P["web_user"], "password": PW})[0] == 200, 180, 3, "web login")
            login()
            arm(1)
            t_arm = time.time()
            time.sleep(max(0, delay - 1))
            fw_.crash()
            t_crash = time.time()
            cli_.wait_until_fails(web, 30, 2)
            fw_.start()
            t_start = time.time()
            fw_.wait_for_shell()
            fw_.wait_for_unit(P["svc"], 420)
            fw_.wait_for_unit("patronus-applyd", 120)
            t_up = time.time()
            back = None
            end = time.time() + 300
            while time.time() < end:
                if cli_.execute(ping, 20)[0] == 0:
                    back = time.time()
                    break
                time.sleep(3)
            rule_gone = fw_.execute("nft list ruleset | grep -F vmt-lockout >/dev/null", 30)[0] != 0
            info = (f"delay={delay}s boot-to-shell={t_up - t_start:.0f}s deadline-at-arm+60s "
                    f"access-back-after-start={'%.0fs' % (back - t_start) if back else 'NEVER (300s)'} rule-gone={rule_gone}")
            print("ROUND-RESULT " + info, flush=True)
            results.append((delay, back is not None and rule_gone))
            m.note(f"round-{rnd}", back is not None and rule_gone, info)
            if not (back is not None and rule_gone):
                diag(f"round{rnd}")
            else:
                for k, c in {"boot-apply-log": "tail -n 25 /var/log/patronus/boot-apply.log 2>&1", "generations": "patronus config generations 2>&1 | tail -n 4"}.items():
                    print(f"==== round{rnd} {k}\n{fw_.execute(c, 30)[1][-1500:]}", flush=True)
        bad = [d for d, ok in results if not ok]
        m.check("every-power-cut-recovers", not bad, f"misses at delays {bad}; all: {results}")

    return Test("commit-confirm-powercut-loop", nodes=[fw, cli], networks=[Network("lan")], run=run, timeout=7200,
                description="power cut at different moments of a pending commit-confirm")
