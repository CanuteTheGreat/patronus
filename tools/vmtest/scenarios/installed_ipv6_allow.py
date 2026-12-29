"""Installed Patronus image: the IPv6 allow setting (SY-038; OpenRC and systemd, one script).

fw = Patronus installed from the ISO by the unattended installer (the published daily image + the changed binaries, no new image).

A veth pair joins the firewall to a network namespace (`v6t`) that stands for a neighbour: it has an IPv4 and an IPv6 address
and pings the firewall in both families, over a real interface (not loopback). What it proves:
 1. default: GET /api/firewall/ipv6 says enabled and IPv6 passes
 2. off through the API: IPv6 no longer passes (kernel state: table inet patronus_v6, and real pings fail), IPv4 still does
 3. the admin is not cut: a continuous IPv4 ping stream through the switch loses nothing, the admin's API session and the shell
    session of this test keep working through both switches (no re-login, no reconnect)
 4. on again: IPv6 passes, the table is gone, still nothing lost on IPv4
 5. off survives a reboot (applied at boot, before anybody logs in), then on again
    python3 -m vmtest run scenarios/installed_ipv6_allow.py --arg iso=patronus-...iso
"""
import json
import os
import shlex
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from vmtest import Disk, Network, Nic, NodeSpec, Test  # noqa: E402
from vmtest import payload  # noqa: E402
from vmtest.recipes import PROJECTS, PW, make_answers, unattended_install  # noqa: E402

NS = "v6t"
LAB = (f"ip netns add {NS}; ip link add v6a type veth peer name v6b; ip link set v6b netns {NS}; "
       "ip addr add 10.77.0.2/24 dev v6a; ip addr add fd01::2/64 dev v6a nodad; ip link set v6a up; "
       f"ip -n {NS} addr add 10.77.0.1/24 dev v6b; ip -n {NS} addr add fd01::1/64 dev v6b nodad; ip -n {NS} link set v6b up; "
       f"ip -n {NS} link set lo up")


def define(args):
    P = PROJECTS["patronus"]
    answers, key = make_answers("patronus")
    fw = NodeSpec(name="fw", mem=int(args.get("mem", 3072)), cpus=2, iso=args.get("iso"), iso_media="usb", firmware="uefi",
                  disks=payload.disks(args, [Disk("24G")]), extra_drives=[(answers, "usb")], ssh_key=key, login_password=PW, console_menu_key="8",
                  boot_timeout=420, nics=[Nic("user", forwards={}, mac="52:54:00:01:00:00"), Nic("lan", mac="52:54:00:01:00:01")])

    def run(m):
        fw = m.fw

        def api(method, path, body=None):
            c = ["curl", "-sk", "-m", "60", "-b", "/tmp/vmt.jar", "-c", "/tmp/vmt.jar", "-X", method,
                 "-H", "content-type: application/json", "-o", "/tmp/vmt.out", "-w", "%{http_code}"]
            if body is not None:
                c += ["-d", json.dumps(body)]
            c.append(f"https://127.0.0.1:{P['port']}/api{path}")
            code = fw.succeed(" ".join(shlex.quote(x) for x in c), timeout=120).strip().splitlines()[-1]
            out = fw.succeed("cat /tmp/vmt.out", timeout=30)
            try:
                return int(code), json.loads(out)
            except ValueError:
                return int(code) if code.isdigit() else 0, out

        def login():
            fw.wait_until(lambda: api("POST", "/auth/login", {"username": P["web_user"], "password": PW})[0] == 200, 300, 5, "web login")

        last = {}

        def ping(fam):
            """a neighbour in the namespace pings the firewall over the veth: True when answered"""
            dst = "fd01::2" if fam == 6 else "10.77.0.2"
            rc, out = fw.execute(f"ip netns exec {NS} ping -{fam} -c 3 -W 1 -i 0.3 {dst} 2>&1", 60)
            last["ping"] = out.strip().replace("\n", " | ")[-300:]
            return rc == 0

        def lab():
            fw.execute(f"ip netns del {NS} 2>/dev/null; ip link del v6a 2>/dev/null; true")
            fw.succeed(LAB)

        def table():
            rc, out = fw.execute("nft list table inet patronus_v6 2>&1")
            return rc == 0 and "drop" in out

        m.phase("install and first boot")
        payload.provision(m, fw, args, unattended_install)
        fw.start()
        m.check("fw-boots-to-login", fw.q.expect(r"login:", fw.T(420)), "")
        fw.wait_for_shell()
        fw.wait_for_unit(P["svc"], 300)
        fw.wait_for_unit("patronus-applyd", 120)
        payload.deploy(m, fw, args)
        payload.needs(m, args, "338b0726d", "IPv6 allow setting")
        fw.wait_until_succeeds(f"timeout 3 bash -c ': </dev/tcp/127.0.0.1/{P['port']}'", 120, 3)
        m.check("applyd-active", True, fw.init.name)
        login()
        lab()

        _, dbg = fw.execute(f"ip -br addr show v6a; ip -n {NS} -br addr; ip neigh show dev v6a; ip -n {NS} neigh; sysctl net.ipv4.conf.all.rp_filter net.ipv4.conf.v6a.rp_filter net.ipv4.icmp_echo_ignore_all; "
                            "nft list chain inet patronus input 2>&1 | head -40; nft list tables", 60)
        print("--- lab state:\n" + dbg, flush=True)
        fw.execute(f"ip netns exec {NS} ping -4 -c 2 -W 1 10.77.0.2 >/dev/null 2>&1", 30)
        _, dbg = fw.execute(f"ip neigh show dev v6a; ip -n {NS} neigh; ip -s link show v6a; ip -n {NS} -s link show v6b; grep -A1 '^Icmp:' /proc/net/snmp; "
                            "sysctl net.ipv4.conf.all.arp_ignore net.ipv4.conf.v6a.arp_ignore net.ipv4.conf.v6a.arp_filter net.ipv4.conf.v6a.accept_local; "
                            "ip route get 10.77.0.1 from 10.77.0.2 iif v6a 2>&1; ip rule; nft list ruleset | grep -c .; nft list chain inet patronus input | grep -n counter", 60)
        print("--- after a ping:\n" + dbg, flush=True)
        m.phase("1. default: IPv6 is allowed and passes")
        code, v = api("GET", "/firewall/ipv6")
        m.check("setting-answers-and-is-on", code == 200 and isinstance(v, dict) and v.get("enabled") is True, f"{code} {str(v)[:120]}")
        m.check("ipv4-ping-passes", ping(4), last["ping"])
        m.check("ipv6-ping-passes-by-default", ping(6), "fd01::1 -> fd01::2")
        m.check("no-v6-table-by-default", not table(), "")

        m.phase("2. off: no IPv6 passes, IPv4 and the admin are untouched")
        fw.succeed(f"ip netns exec {NS} sh -c 'nohup ping -4 -i 0.2 -D 10.77.0.2 >/tmp/stream4.log 2>&1 &'")
        fw.succeed("sleep 3")
        seen_before = int(fw.succeed(f"ip netns exec {NS} sh -c 'grep -c \"bytes from\" /tmp/stream4.log || true'").strip().splitlines()[-1])
        m.check("ipv4-stream-running", seen_before >= 5, str(seen_before))
        code, r = api("PUT", "/firewall/ipv6", {"enabled": False})
        m.check("off-accepted", code == 200, f"{code} {str(r)[:160]}")
        m.check("kernel-has-the-v6-drop-table", table(), "nft list table inet patronus_v6")
        m.check("ipv6-ping-fails-when-off", not ping(6), "fd01::1 -> fd01::2")
        m.check("ipv4-ping-passes-when-off", ping(4), "10.77.0.1 -> 10.77.0.2")
        code, v = api("GET", "/firewall/ipv6")      # same session cookie: no re-login needed
        m.check("admin-session-survives-off", code == 200 and v.get("enabled") is False, f"{code} {str(v)[:100]}")
        m.check("shell-session-survives-off", fw.succeed("echo alive").strip() == "alive", "")

        m.phase("3. on again")
        code, r = api("PUT", "/firewall/ipv6", {"enabled": True})
        m.check("on-accepted", code == 200, f"{code} {str(r)[:160]}")
        m.check("v6-table-gone", not table(), "")
        m.check("ipv6-ping-passes-again", ping(6), "fd01::1 -> fd01::2")
        code, v = api("GET", "/firewall/ipv6")
        m.check("admin-session-survives-on", code == 200 and v.get("enabled") is True, f"{code} {str(v)[:100]}")
        fw.succeed("sleep 2")
        fw.succeed(f"ip netns exec {NS} pkill -INT -x ping; sleep 1")
        log = fw.succeed(f"ip netns exec {NS} cat /tmp/stream4.log")
        tx = [l for l in log.splitlines() if "packets transmitted" in l]
        m.check("ipv4-stream-lost-nothing-through-both-switches", bool(tx) and " 0% packet loss" in tx[-1], tx[-1] if tx else log[-200:])

        m.phase("4. off survives a reboot")
        code, r = api("PUT", "/firewall/ipv6", {"enabled": False})
        m.check("off-accepted-again", code == 200, f"{code}")
        fw.reboot(420)
        fw.wait_for_shell()
        fw.wait_for_unit(P["svc"], 300)
        fw.wait_for_unit("patronus-applyd", 120)
        m.check("fw-back-after-reboot", True, fw.init.name)
        fw.wait_until(table, 180, 5, "v6 drop table after boot")
        lab()
        m.check("ipv6-still-off-after-reboot", not ping(6), "fd01::1 -> fd01::2")
        m.check("ipv4-works-after-reboot", ping(4), "")
        login()
        code, v = api("GET", "/firewall/ipv6")
        m.check("stored-off-after-reboot", code == 200 and v.get("enabled") is False, f"{code} {str(v)[:100]}")
        code, r = api("PUT", "/firewall/ipv6", {"enabled": True})
        m.check("on-after-reboot", code == 200 and ping(6) and not table(), f"{code}")
        m.note("init-system", True, fw.init.name)

    return Test("installed-ipv6-allow", nodes=[fw], networks=[Network("lan")], run=run, timeout=3600,
                description="installed Patronus: IPv6 allow off/on through the API drops/passes IPv6, IPv4 and the admin session untouched, off survives a reboot")
