"""Installed Patronus image: NIC offload tunables (ethtool -K) through the API, applied by the kernel, kept over a reboot (OpenRC and systemd, one script).

fw = Patronus installed from the ISO by the unattended installer; the virtio NIC enp0s1 (WAN, QEMU user net) is the card under test.

What it proves on the SHIPPED image:
 1. the feature page answers and lists the card's features from the kernel (`ethtool -k`), a changeable one and a fixed one
 2. a changeable feature (GRO, and TSO when changeable) switched OFF through the API is OFF in the kernel (`ethtool -k`)
 3. a feature the card marks fixed is refused with a readable sentence and nothing is stored; so are an unknown name, a name with
    shell/option text in it, and a device that does not exist (nothing reaches ethtool)
 4. after a reboot the feature is still off (the boot applier ran it), with no operator action
 5. a driver/link reset that puts the feature back (simulated with ethtool -K ... on) is put right again by applyd's watcher
 6. the CLI (`patronus offload show/set`) agrees and refuses the same fixed feature

    python3 -m vmtest run scenarios/installed_nic_offload.py --arg iso=patronus-...iso
"""
import json
import os
import re
import shlex
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from vmtest import Disk, Network, Nic, NodeSpec, Test  # noqa: E402
from vmtest import payload  # noqa: E402
from vmtest.recipes import PROJECTS, PW, make_answers, unattended_install  # noqa: E402

DEV = "enp0s1"                   # the virtio NIC under test (QEMU user net, first port)
WISH = ("gro", "tso")            # switched off when the card lets us (gro always; tso only when changeable)
LONG = {"gro": "generic-receive-offload", "tso": "tcp-segmentation-offload", "lro": "large-receive-offload",
        "txvlan": "tx-vlan-offload", "rxvlan": "rx-vlan-offload", "rxhash": "receive-hashing"}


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

        def kernel(feature):
            """-> 'on' | 'off' | None: `ethtool -k` of the card, by the name ethtool prints."""
            out = fw.succeed(f"ethtool -k {DEV}")
            mm = re.search(rf"^{LONG[feature]}: (on|off)(.*)$", out, re.M)
            return (mm.group(1), "[fixed]" in mm.group(2)) if mm else None

        m.phase("install and first boot")
        payload.provision(m, fw, args, unattended_install)
        fw.start()
        m.check("fw-boots-to-login", fw.q.expect(r"login:", fw.T(420)), "")
        fw.wait_for_shell()
        fw.wait_for_unit(P["svc"], 300)
        fw.wait_for_unit("patronus-applyd", 120)
        payload.deploy(m, fw, args)       # base_disk + payload_dir: the changed binaries on the installed daily image, as an update puts them
        payload.needs(m, args, "a9a8ffd21", "NIC offload tunables")
        fw.wait_until_succeeds(f"timeout 3 bash -c ': </dev/tcp/127.0.0.1/{P['port']}'", 120, 3)
        m.check("applyd-active", True, fw.init.name)
        login()
        m.note("ethtool-k-before", True, " | ".join(l.strip() for l in fw.succeed(f"ethtool -k {DEV}").splitlines()[:14])[:700])

        m.phase("1. the page lists what the card offers")
        code, v = api("GET", "/svc/offload")
        m.check("offload-page-answers", code == 200 and isinstance(v, dict) and v.get("schema", {}).get("slug") == "offload", f"{code} {str(v)[:200]}")
        code, v = api("POST", "/svc/offload/action/features", {})
        devs = {d["device"]: {f["name"]: f for f in d["features"]} for d in (v.get("devices", []) if isinstance(v, dict) else [])}
        feats = devs.get(DEV, {})
        m.check("card-features-listed-from-the-kernel", code == 200 and "gro" in feats and feats["gro"]["changeable"] and feats["gro"]["on"], f"{DEV}: {sorted(feats)}")
        fixed = [n for n, f in feats.items() if f["fixed"]]
        m.check("card-has-a-fixed-feature-to-test-with", bool(fixed), f"fixed on {DEV}: {fixed}")
        for n in WISH:
            m.check(f"kernel-state-matches-the-listing-{n}", (kernel(n) or ("?", 0))[0] == ("on" if feats.get(n, {}).get("on") else "off"), f"{n}")

        m.phase("2. refusals: fixed feature, unknown names, no device; nothing stored")
        code, r = api("POST", "/svc/offload/settings", {"interface": DEV, "feature": fixed[0], "state": "on"})
        msg = r.get("error", "") if isinstance(r, dict) else str(r)
        m.check("fixed-feature-refused-readably", code == 400 and "fixed" in msg and DEV in msg and "\n" not in msg, f"{code} {msg[:240]}")
        for bad in ("bogus", "gro; reboot", "--change", "$(id)", ""):
            code, r = api("POST", "/svc/offload/settings", {"interface": DEV, "feature": bad, "state": "off"})
            m.check(f"unknown-name-refused-{re.sub('[^a-z]', '_', bad) or 'empty'}", code == 400, f"{code} {str(r)[:200]}")
        code, r = api("POST", "/svc/offload/settings", {"interface": "nosuch0", "feature": "gro", "state": "off"})
        m.check("missing-device-refused", code == 400 and "no such device" in str(r), f"{code} {str(r)[:200]}")
        code, r = api("POST", "/svc/offload/settings", {"interface": "-K", "feature": "gro", "state": "off"})
        m.check("option-looking-device-refused", code == 400, f"{code} {str(r)[:200]}")
        code, v = api("GET", "/svc/offload")
        m.check("nothing-stored-by-the-refusals", v["collections"]["settings"] == [], str(v["collections"])[:200])
        m.check("kernel-untouched-by-the-refusals", kernel("gro")[0] == "on", "gro still on")

        m.phase("3. switch features off through the API: the kernel follows")
        done = []
        for n in WISH:
            if n in feats and feats[n]["changeable"] and feats[n]["on"]:
                code, r = api("POST", "/svc/offload/settings", {"interface": DEV, "feature": n, "state": "off"})
                m.check(f"api-accepts-{n}-off", code == 201, f"{code} {str(r)[:200]}")
                done.append(n)
        m.check("gro-was-set", "gro" in done, str(done))
        for n in done:
            m.check(f"kernel-has-{n}-off", kernel(n)[0] == "off", fw.succeed(f"ethtool -k {DEV} | grep -E '{LONG[n]}'").strip())
        code, r = api("POST", "/svc/offload/settings", {"interface": DEV, "feature": "gro", "state": "on"})
        m.check("same-feature-twice-refused", code == 400, f"{code} {str(r)[:160]}")
        code, v = api("POST", "/svc/offload/action/features", {})
        gro = [f for d in v["devices"] if d["device"] == DEV for f in d["features"] if f["name"] == "gro"][0]
        m.check("listing-shows-off-and-wanted-off", gro["on"] is False and gro["wanted"] == "off", str(gro))

        m.phase("4. CLI agrees")
        out = fw.succeed(f"patronus offload show {DEV} --json")
        m.check("cli-show-json", '"gro"' in out and '"wanted": "off"' in out, out[:160].replace("\n", " "))
        st, out = fw.execute(f"patronus offload set {DEV} {fixed[0]} on 2>&1")
        m.check("cli-refuses-the-fixed-feature", st != 0 and "fixed" in out, out.strip()[:200])

        m.phase("5. a driver reset puts a feature back: the watcher puts it right")
        fw.succeed(f"ethtool -K {DEV} gro on")
        m.check("simulated-reset-turned-gro-on", kernel("gro")[0] == "on", "gro on")
        fw.wait_until(lambda: kernel("gro")[0] == "off", 120, 5, "gro off again")
        m.check("applyd-watcher-restored-gro-off", True, "within the watcher's interval")

        m.phase("6. reboot: still off, nobody touches it")
        fw.reboot(420)
        fw.wait_for_shell()
        fw.wait_for_unit(P["svc"], 300)
        fw.wait_for_unit("patronus-applyd", 120)
        m.check("fw-back-after-reboot", True, fw.init.name)
        fw.wait_until(lambda: kernel("gro")[0] == "off", 180, 5, "gro off after reboot")
        for n in done:
            m.check(f"kernel-has-{n}-off-after-reboot", kernel(n)[0] == "off", fw.succeed(f"ethtool -k {DEV} | grep -E '{LONG[n]}'").strip())
        login()
        code, v = api("GET", "/svc/offload")
        rows = v["collections"]["settings"]
        m.check("settings-survived-the-reboot", {r["feature"] for r in rows} == set(done), str(rows)[:200])
        out = fw.succeed("patronus apply --phase interfaces 2>&1 | grep -i offload || true")
        m.note("boot-apply-offload-line", True, out.strip()[:300])
        fw.screenshot("fw-nic-offload")
        m.note("init-system", True, fw.init.name)

    return Test("installed-nic-offload", nodes=[fw], networks=[Network("lan")], run=run, timeout=3600,
                description="installed Patronus: NIC offload feature off via API reaches the kernel, fixed/unknown refused, survives a reboot and a driver reset")
