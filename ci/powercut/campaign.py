#!/usr/bin/env python3
"""campaign.py COMBO N [--seed S] [--out DIR]: N power cuts of an update (version X -> Y, real Portage, update.safe_swap on) at random moments in
every phase, each followed by the checks of the task. Runs in the container of the combo (/dev/kvm, tap, NET_ADMIN).

A cut = kill -9 of QEMU and then the disk (lossy_nbd.py) loses what the guest never flushed (none, a prefix, or a random subset of the sectors).
Result per cut: cut-NN.json; summary: summary.json. `did_not_recover` counts cuts after which the machine, left alone (nobody at the console,
the hourly trigger of the update engine as cron would run it), is not back on the old or the new version complete and healthy.
"""
import argparse, json, os, random, re, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pcvm import Box, sh, LAN_GUEST, LAN_CLIENT, TRAFFIC_PORT

PW = "Kx9!mQv2-tle-77Zp"; WEBUSER = "pxadmin"
X, Y = "0.2.0_p202612270100", "0.2.0_p202612270200"

# (name, anchor, lo, hi, weight): anchor "update" = seconds after the update was started, "reboot" = after the reboot command was given
# (so the shutdown, the boot loader, the kernel and the first boot are all in). Measured by the pilot of the combo (pilot.py).
SEGMENTS = [
    ("sync-and-prepare", "update", 0.5, 16, 3),
    ("quickpkg-and-keep-files", "update", 16, 32, 4),
    ("download-and-prove-installable", "update", 32, 49, 4),
    ("unpack-and-merge", "update", 49, 54, 6),
    ("post-install-and-restart", "update", 54, 62, 4),
    ("shutdown", "reboot", 0.5, 12, 3),
    ("firmware-boot-loader-kernel", "reboot", 12, 40, 4),
    ("first-boot", "reboot", 40, 100, 4),
]
PROBE_DONE = "pgrep -f '[p]atronus autoupdate run' >/dev/null && echo busy || echo done"


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


class Run:
    def __init__(self, combo, out, seed):
        self.combo, self.init = combo, combo.split("-")[0]
        self.O = f"/w/out/{combo}"; self.out = out; os.makedirs(out, exist_ok=True)
        self.rng = random.Random(seed)
        self.fp0 = open(f"{self.O}/fp0.txt").read()
        self.base = f"{self.O}/base2.raw"

    # ---------------- guest helpers
    def put_scripts(self, box):
        os.system(f"tar -C /w/guest-scripts -c . | ssh -q -i {box.key} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@{LAN_GUEST} 'rm -rf /root/pc; mkdir /root/pc; tar -x -C /root/pc'")

    def fingerprint(self, box):
        rc, o = box.ssh(f"bash /root/pc/guest_fp.sh {self.init}", timeout=180)
        return o

    def web_login(self):
        r = sh(["curl", "-sk", "-m", "20", "-o", "/dev/null", "-w", "%{http_code}", "-X", "POST", "-H", "content-type: application/json",
                "-d", json.dumps({"username": WEBUSER, "password": PW}), f"https://{LAN_GUEST}/api/auth/login"])
        return r.stdout.strip()

    def traffic(self):
        """a LAN client (this container, 10.77.0.50) reaches the 'internet' (a server on the container's loopback, seen from the guest's WAN
        as 10.0.2.2) THROUGH the router: forwarding, NAT and firewall of the product"""
        r = sh(["curl", "-s", "-m", "15", "--interface", LAN_CLIENT, f"http://10.0.2.2:{TRAFFIC_PORT}/ok"])
        return r.stdout.strip() == "traffic-ok"

    def services_ok(self, fp):
        return ("patronus-firewall=active" in fp and "patronus-applyd=active" in fp and "patronus-web=active" in fp
                and re.search(r"^failed=\s*$", fp, re.M) is not None)

    def settled(self, box, tries=30):
        """services up, web login 200 and traffic through the router; polls (no fixed deadline beyond `tries` polls of 6 s after sshd answered)"""
        for _ in range(tries):
            fp = self.fingerprint(box)
            if self.services_ok(fp) and self.web_login() == "200" and self.traffic():
                return True, fp
            time.sleep(6)
        return False, self.fingerprint(box)

    def compare(self, fp):
        """config identical = the settings, routing and saved firewall rule sections are the same as the baseline's"""
        def sect(t, names):
            out = {}
            cur = None
            for l in t.splitlines():
                m = re.match(r"^--- (.*)$", l)
                if m and not l.startswith("--- store") and not l.startswith("--- patronus.toml") and not l.startswith("--- unmerged"):
                    cur = m.group(1); out[cur] = []
                elif cur is not None:
                    out[cur].append(l)
                elif False:
                    pass
            return out
        a, b = sect(self.fp0, None), sect(fp, None)
        diff = {}
        for k in ("settings", "routing and rules", "saved firewall rule"):
            if a.get(k) != b.get(k):
                diff[k] = {"before": a.get(k), "now": b.get(k)}
        return diff

    def version_of(self, fp):
        m = re.search(r"^version=net-firewall/patronus-(\S+)$", fp, re.M)
        return m.group(1) if m else None

    def package_complete(self, fp):
        return (re.search(r"^vdb_entries=1$", fp, re.M) and re.search(r"^merging_dirs=0$", fp, re.M)
                and re.search(r"^qcheck_bad=none$", fp, re.M) and re.search(r"^cli_runs=yes$", fp, re.M)
                and re.search(r"^unmerged_cfg=0$", fp, re.M))

    # ---------------- one cut
    def cycle(self, n, seg, tmark):
        name, anchor, lo, hi, _ = seg
        t_cut = self.rng.uniform(lo, hi)
        res = dict(n=n, segment=name, anchor=anchor, t_cut=round(t_cut, 2), began=time.strftime("%F %T"))
        work = f"{self.out}/box{n:02d}"
        box = Box(self.base, f"{self.O}/OVMF_VARS.fd", f"{self.O}/test_key", work, seed=self.rng.randrange(1 << 32))
        try:
            box.start_disk(); box.start_vm()
            if not box.wait_ssh():
                res["error"] = "baseline did not boot"; return res
            time.sleep(45)
            self.put_scripts(box)
            ok0, fp = self.settled(box)
            res["baseline_ok"] = ok0 and self.version_of(fp) == X
            # ---- the update, and the cut
            t0 = time.time()
            box.ssh("setsid nohup patronus autoupdate run --now > /root/au.out 2>&1 < /dev/null &", timeout=30)
            if anchor == "update":
                while time.time() - t0 < t_cut:
                    time.sleep(0.05)
                res["state_at_cut"] = "update running"
            else:
                while True:       # let the update finish, then reboot, then cut
                    rc, o = box.ssh(PROBE_DONE, timeout=30)
                    if "done" in o:
                        break
                    time.sleep(2)
                res["update_finished_after"] = round(time.time() - t0, 1)
                box.ssh("sync", timeout=60)
                box.ssh("setsid nohup reboot > /dev/null 2>&1 < /dev/null &", timeout=30)
                t1 = time.time()
                while time.time() - t1 < t_cut:
                    time.sleep(0.05)
            c = box.cut()
            res["cut"] = {k: c[k] for k in ("mode", "volatile_blocks", "kept", "lost", "flushes", "fua", "writes")}
            res["cut_at_s_since_anchor"] = round(c["t"] - (t0 if anchor == "update" else t1), 2)
            time.sleep(1)
            # ---- power back: nobody at the console
            box.start_vm(); tb = time.time()
            up = box.wait_ssh()
            res["boots_by_itself"] = up
            res["boot_seconds"] = round(time.time() - tb, 1)
            if not up:
                res["serial_tail"] = open(box.serial_log, errors="replace").read()[-1500:]
                res["did_not_recover"] = True
                return res
            time.sleep(20)
            self.put_scripts(box)
            # ---- what a machine nobody touched looks like right after the boot
            okb, fpb = self.settled(box, tries=10)
            res["at_boot"] = dict(ok=okb, version=self.version_of(fpb), package_complete=bool(self.package_complete(fpb)),
                                  services=self.services_ok(fpb), traffic=self.traffic(), web=self.web_login(),
                                  config_diff=bool(self.compare(fpb)))
            rc, o = box.ssh("cat /var/lib/patronus/autoupdate/run.json 2>/dev/null | head -c 600; ls /var/lib/patronus/autoupdate/rollback 2>/dev/null | head", timeout=30)
            res["journal_at_boot"] = o.strip()[:700]
            # ---- the hourly trigger (what cron / the timer does, no --now): finds the interrupted run
            rc, o = box.ssh("patronus autoupdate run 2>&1 | tail -n 8", timeout=1800)
            res["recover_run"] = o.strip()[-700:]
            time.sleep(10)
            okf, fpf = self.settled(box)
            ver = self.version_of(fpf)
            diff = self.compare(fpf)
            res["after"] = dict(ok=okf, version=ver, package_complete=bool(self.package_complete(fpf)), config_diff=diff,
                                web=self.web_login(), traffic=self.traffic(), services=self.services_ok(fpf))
            if ver not in (X, Y):
                res["after"]["bad_version"] = ver
            # ---- the next update works
            rc, o = box.ssh("patronus autoupdate run --now 2>&1 | tail -n 6", timeout=1800)
            res["next_update"] = o.strip()[-500:]
            time.sleep(20)
            if ver == X:
                box.ssh("sync; reboot", timeout=60); time.sleep(15); box.wait_ssh(); time.sleep(40); self.put_scripts(box)
            okn, fpn = self.settled(box)
            res["next"] = dict(version=self.version_of(fpn), ok=okn, package_complete=bool(self.package_complete(fpn)), config_diff=bool(self.compare(fpn)))
            good = (okf and ver in (X, Y) and res["after"]["package_complete"] and not diff
                    and okn and res["next"]["version"] == Y and res["next"]["package_complete"] and not res["next"]["config_diff"])
            res["did_not_recover"] = not good
            res["final_version_after_recovery"] = ver
            return res
        finally:
            box.shutdown()
            json.dump(res, open(f"{self.out}/cut-{n:02d}.json", "w"), indent=1)
            log(f"cut {n:02d} {name} t={t_cut:.1f}: boots={res.get('boots_by_itself')} at_boot_ok={res.get('at_boot', {}).get('ok')} "
                f"after={res.get('after', {}).get('version')} dnr={res.get('did_not_recover')} cut={res.get('cut', {}).get('mode')}")
            sh(f"rm -rf {work}/delta.raw")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("combo"); ap.add_argument("n", type=int)
    ap.add_argument("--seed", type=int, default=int(time.time()))
    ap.add_argument("--out", default=None)
    ap.add_argument("--first", type=int, default=1)
    a = ap.parse_args()
    out = a.out or f"/w/out/{a.combo}/campaign"
    r = Run(a.combo, out, a.seed)
    # the server the guest's WAN reaches (the 'internet' of the traffic check)
    sh(f"pkill -f '[t]raffic-ok-server' || true")
    subprocess.Popen(["python3", "-c", "import http.server as h\nclass H(h.BaseHTTPRequestHandler):\n def do_GET(s):\n  s.send_response(200); s.end_headers(); s.wfile.write(b'traffic-ok')\n def log_message(*a): pass\nh.HTTPServer(('127.0.0.1', %d), H).serve_forever()  # traffic-ok-server" % TRAFFIC_PORT],
                     start_new_session=True)
    time.sleep(1)
    # segments in turn by weight, shuffled
    plan = [s for s in SEGMENTS for _ in range(s[4])]
    while len(plan) < a.n:
        plan += [s for s in SEGMENTS]
    r.rng.shuffle(plan)
    plan = plan[:a.n]
    log("campaign", a.combo, "cuts", a.n, "seed", a.seed)
    results = []
    for i, seg in enumerate(plan, a.first):
        results.append(r.cycle(i, seg, None))
    summ = dict(combo=a.combo, cuts=len(results), did_not_recover=sum(1 for x in results if x.get("did_not_recover")),
                booted_by_itself=sum(1 for x in results if x.get("boots_by_itself")),
                healthy_at_boot=sum(1 for x in results if x.get("at_boot", {}).get("ok")),
                segments={s[0]: sum(1 for x in results if x["segment"] == s[0]) for s in SEGMENTS},
                final_versions={v: sum(1 for x in results if x.get("final_version_after_recovery") == v) for v in (X, Y)},
                cut_modes={m: sum(1 for x in results if x.get("cut", {}).get("mode") == m) for m in ("none", "prefix", "subset", "torn-heavy")})
    json.dump(summ, open(f"{out}/summary.json", "w"), indent=1)
    log(json.dumps(summ))


if __name__ == "__main__":
    main()
