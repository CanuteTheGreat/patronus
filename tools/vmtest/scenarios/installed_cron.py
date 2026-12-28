"""Cron jobs on a real installed Patronus (OpenRC and systemd images, one script).

fw = Patronus installed from the ISO by the unattended installer (WAN = QEMU user net, one LAN NIC unused).

Proves on the SHIPPED image what the unit tests cannot (cronie, /etc/cron.d, the init system, a reboot):
 1. a job created through the API (every minute, `touch`) really runs: the file appears; a job as `root` and one as `nobody` both run as
    the account asked for, and `%` in a command reaches the command literally
 2. the jobs sit in ONE managed file, /etc/cron.d/patronus-jobs (marker line, mode 0644, no temp file left next to it)
 3. a malformed schedule, a multi-line command and an unknown account are refused with a readable message and change nothing
 4. disabling a job removes its entry and it stops running; deleting the last enabled job removes the file
 5. the CLI (`patronus cron add/list/disable/remove`) uses the same store and applier
 6. the jobs survive a reboot: after it the file is still there, cronie runs and the job fires again

    python3 -m vmtest run scenarios/installed_cron.py --arg iso=patronus-...iso
"""
import json
import os
import shlex
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from vmtest import Disk, Network, Nic, NodeSpec, Test  # noqa: E402
from vmtest import payload  # noqa: E402
from vmtest.recipes import PROJECTS, PW, make_answers, unattended_install  # noqa: E402

CRON_FILE = "/etc/cron.d/patronus-jobs"
ROOT_OUT, NOBODY_OUT, PCT_OUT = "/var/tmp/vmt-cron-root", "/tmp/vmt-cron-nobody", "/tmp/vmt-cron-pct"


def define(args):
    P = PROJECTS["patronus"]
    answers, key = make_answers("patronus")
    fw = NodeSpec(name="fw", mem=int(args.get("mem", 3072)), cpus=2, iso=args.get("iso"), iso_media="usb", firmware="uefi",
                  disks=payload.disks(args, [Disk("24G")]), extra_drives=[(answers, "usb")], ssh_key=key, login_password=PW, console_menu_key="8",
                  boot_timeout=420, nics=[Nic("user", forwards={}, mac="52:54:00:01:00:00"), Nic("lan", mac="52:54:00:01:00:01")])  # the NICs of the baseline install (pinned names)

    def run(m):
        fw_ = m.fw

        def api(method, path, body=None):
            c = ["curl", "-sk", "-m", "120", "-b", "/tmp/vmt.jar", "-c", "/tmp/vmt.jar", "-X", method,
                 "-H", "content-type: application/json", "-o", "/tmp/vmt.out", "-w", "%{http_code}"]
            if body is not None:
                c += ["-d", json.dumps(body)]
            c.append(f"https://127.0.0.1:{P['port']}/api{path}")
            code = fw_.succeed(" ".join(shlex.quote(x) for x in c), timeout=150).strip().splitlines()[-1]
            out = fw_.succeed("cat /tmp/vmt.out", timeout=30)
            try:
                return int(code), out
            except ValueError:
                return 0, out

        def login():
            fw_.wait_until(lambda: api("POST", "/auth/login", {"username": P["web_user"], "password": PW})[0] == 200, 300, 5, "web login")

        def job(name, cmd, user="nobody", **kw):
            return {"name": name, "minute": "*/1", "command": cmd, "user": user, **kw}

        def cron_file():
            return fw_.execute(f"cat {CRON_FILE} 2>&1")[1]

        m.phase("install and first boot")
        payload.provision(m, fw_, args, unattended_install)
        fw_.start()
        m.check("fw-boots-to-login", fw_.q.expect(r"login:", fw_.T(420)), "")
        fw_.wait_for_shell()
        fw_.wait_for_unit(P["svc"], 300)
        fw_.wait_for_unit("patronus-applyd", 120)
        fw_.wait_for_unit("cronie", 120)
        payload.deploy(m, fw_, args)      # base_disk + payload_dir: the changed binaries on the installed daily image, as an update puts them
        payload.needs(m, args, "a8c2b58c4", "cron jobs (store-backed scheduled commands)")
        fw_.wait_until_succeeds(f"timeout 3 bash -c ': </dev/tcp/127.0.0.1/{P['port']}'", 120, 3)
        m.note("init-system", True, fw_.init.name)
        m.check("cronie-is-the-cron-daemon", fw_.execute("test -x /usr/sbin/crond")[0] == 0, "/usr/sbin/crond")
        login()
        m.check("no-cron-file-before-any-job", fw_.execute(f"test -e {CRON_FILE}")[0] != 0, "")

        m.phase("1. malformed jobs are refused readably and change nothing")
        for what, bad, word in (("schedule", job("bad", "true", minute="61"), "minute"),
                                ("step", job("bad", "true", hour="*/0"), "hour"),
                                ("newline", job("bad", "true\nroot reboot"), "command"),
                                ("account", job("bad", "true", user="ron"), "run as")):
            code, out = api("POST", "/svc/cron/jobs", bad)
            m.check(f"refused-{what}", code == 400 and word in out.lower() and "error" in out.lower(), f"HTTP {code} {out[:200]}")
        code, out = api("GET", "/svc/cron")
        m.check("nothing-stored-by-refused-jobs", code == 200 and json.loads(out)["collections"]["jobs"] == [], out[:200])
        m.check("still-no-cron-file", fw_.execute(f"test -e {CRON_FILE}")[0] != 0, "")

        m.phase("2. jobs run, as the account asked for")
        fw_.succeed(f"rm -f {ROOT_OUT} {NOBODY_OUT} {PCT_OUT}")
        code, out = api("POST", "/svc/cron/jobs", job("tick-root", f"id -un > {ROOT_OUT}", user="root", description="vmtest every minute"))
        m.check("root-job-created", code == 201, f"HTTP {code} {out[:200]}")
        code, out = api("POST", "/svc/cron/jobs", job("tick-nobody", f"id -un > {NOBODY_OUT}"))
        m.check("nobody-job-created", code == 201, f"HTTP {code} {out[:200]}")
        code, out = api("POST", "/svc/cron/jobs", job("pct", f"date +%s > {PCT_OUT}", user="root"))
        m.check("percent-job-created", code == 201, f"HTTP {code} {out[:200]}")
        cf = cron_file()
        m.check("one-managed-file", "Managed by Patronus" in cf and "root id -un" in cf and "nobody id -un" in cf, cf[-600:])
        _, ls = fw_.execute("ls -l /etc/cron.d; stat -c '%a %U' " + CRON_FILE)
        m.check("file-mode-0644-root-no-temp", "644 root" in ls and "patronus-new" not in ls, ls[-400:])
        fw_.wait_until_succeeds(f"test -s {ROOT_OUT} && test -s {NOBODY_OUT} && test -s {PCT_OUT}", 200, 5)
        who = fw_.succeed(f"cat {ROOT_OUT} {NOBODY_OUT}").split()
        m.check("jobs-ran-as-the-chosen-accounts", who == ["root", "nobody"], str(who))
        stamp = fw_.succeed(f"cat {PCT_OUT}").strip()
        m.check("percent-reaches-the-command-literally", stamp.isdigit() and int(stamp) > 1_600_000_000, stamp)

        m.phase("3. disable removes the entry and the job stops")
        rows = {r["name"]: r["id"] for r in json.loads(api("GET", "/svc/cron")[1])["collections"]["jobs"]}
        code, out = api("PUT", f"/svc/cron/jobs/{rows['tick-nobody']}", {"enabled": False})
        m.check("disable-accepted", code == 200, f"HTTP {code} {out[:200]}")
        cf = cron_file()
        m.check("disabled-entry-gone-others-stay", "nobody id -un" not in cf and "root id -un" in cf, cf[-500:])
        fw_.succeed(f"rm -f {NOBODY_OUT}")
        time.sleep(130)
        m.check("disabled-job-does-not-run", fw_.execute(f"test -e {NOBODY_OUT}")[0] != 0, "file reappeared")
        m.check("enabled-job-still-runs", fw_.execute(f"test -s {ROOT_OUT}")[0] == 0, "")

        m.phase("4. CLI shares the store and the applier")
        out = fw_.succeed("patronus cron list")
        m.check("cli-list", "tick-root" in out and "tick-nobody" in out and "off" in out, out)
        fw_.succeed("patronus cron enable tick-nobody")
        m.check("cli-enable-writes-entry", "nobody id -un" in cron_file(), cron_file()[-300:])
        code, out = fw_.execute("patronus cron add bad '61 * * * *' true 2>&1")
        m.check("cli-refuses-bad-schedule", code != 0 and "minute" in out.lower(), out[-300:])
        fw_.succeed("patronus cron add cli-job '*/1 * * * *' 'touch /tmp/vmt-cron-cli' --user nobody")
        fw_.succeed("patronus cron remove cli-job")

        m.phase("5. jobs survive a reboot")
        fw_.succeed("sync")
        fw_.reboot(420)
        fw_.wait_for_unit(P["svc"], 420)
        fw_.wait_for_unit("cronie", 120)
        cf = cron_file()
        m.check("file-intact-after-reboot", "Managed by Patronus" in cf and "root id -un" in cf and "nobody id -un" in cf, cf[-400:])
        fw_.succeed(f"rm -f {ROOT_OUT} {NOBODY_OUT}")
        fw_.wait_until_succeeds(f"test -s {ROOT_OUT} && test -s {NOBODY_OUT}", 200, 5)
        m.check("jobs-fire-again-after-reboot", True, "both files recreated")

        m.phase("6. deleting every job removes the file")
        login()
        rows = {r["name"]: r["id"] for r in json.loads(api("GET", "/svc/cron")[1])["collections"]["jobs"]}
        for name, jid in rows.items():
            code, out = api("DELETE", f"/svc/cron/jobs/{jid}")
            m.check(f"deleted-{name}", code == 200, f"HTTP {code} {out[:120]}")
        m.check("file-removed-when-empty", fw_.execute(f"test -e {CRON_FILE}")[0] != 0, cron_file())
        fw_.succeed(f"rm -f {ROOT_OUT}")
        time.sleep(75)
        m.check("no-job-runs-after-delete", fw_.execute(f"test -e {ROOT_OUT}")[0] != 0, "")

    return Test("installed-cron", nodes=[fw], networks=[Network("lan")], run=run, timeout=4800,
                description="cron jobs from the API/CLI run via cronie on the installed image, disable/delete removes them, malformed ones are refused, survive a reboot")
