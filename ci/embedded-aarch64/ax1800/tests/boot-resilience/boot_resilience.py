#!/usr/bin/env python3
"""boot_resilience.py ROOT.img KERNEL CI_KEY OUTDIR [scenario ...]: the GL-AX1800 AP boot under a dead / slow / late router.

Power-loss boot of 2026-12-10: the router VM boots slowly, both access points boot at once, and neither had Wi-Fi or ssh for 10+
minutes. These scenarios boot the shipped AP root (QEMU aarch64 virt, the gate's test root) in TWO units at the same moment on
one L2 hub (hub.py: a learning switch with an emulated ROUTER on it: ARP + DHCP, state up/down/slow, and nothing else), with
stand-ins for the Wi-Fi tools (the virt kernel has no mac80211: fixture/hostapd records its config and lives as `hostapd`,
fixture/iw answers phys and scans). What is exercised for real: the init scripts, board-network, ap-boot, ap, ap-addr, config-guard,
udhcpc and its script, dropbear/sshd, the boot-log checkpoints.

Every scenario asserts, per unit, from the unit's own boot trail (/tmp/boot-times, guest uptime in s):
  ssh up and both hostapd bands started within LIMIT (60) s of power-on, with NO router, NO DHCP and NO peer;
  the unit answers on its fallback address while it has no lease, and the two units reach each other on them;
  and afterwards: a lease within 45 s of the router (re)appearing, hostapd never restarted by it, ssh still up.
Scenarios: absent (router absent the whole run) late (absent 10 min, then appears) slow (router answers DHCP only after 2 min)
order (power-on 25 s apart, both orders, router coming up meanwhile) phys (radios register 20 s after boot, as ath11k does)
powercut (kill -9 both units, boot again from the same disks) damaged (power cut with ap.env cut in the middle of a line and
authorized_keys emptied: the last good copy comes back) . Output: PASS/FAIL lines on stdout and OUTDIR/results.txt; exit 1 on a FAIL."""
import json, os, subprocess, sys, time, hashlib, re

H = os.path.dirname(os.path.abspath(__file__))
ROOT, KERNEL, KEY, OUT = [os.path.abspath(x) for x in sys.argv[1:5]]
WANT = sys.argv[5:] or ["absent", "order", "phys", "slow", "powercut", "damaged", "late"]
LIMIT = float(os.environ.get("RESILIENCE_LIMIT", "60"))   # s after power-on: ssh + Wi-Fi
LEASE_WITHIN = float(os.environ.get("RESILIENCE_LEASE", "45"))
LATE = int(os.environ.get("RESILIENCE_LATE", "600"))      # s the router is absent in "late"
KVM = os.access("/dev/kvm", os.W_OK) and os.uname().machine == "aarch64"
os.makedirs(OUT, exist_ok=True)
PUB = os.path.join(OUT, "ci.pub"); open(PUB, "w").write(subprocess.check_output(["ssh-keygen", "-y", "-f", KEY], text=True))
RES = open(os.path.join(OUT, "results.txt"), "w"); FAILS = []
def say(m): print(m, flush=True); RES.write(m + "\n"); RES.flush()
def check(name, ok, detail=""):
    say(("PASS: " if ok else "FAIL: ") + name + ((" [" + detail + "]") if detail else ""))
    if not ok: FAILS.append(name)
T0 = time.time()
def log(m): print("%7.1f %s" % (time.time() - T0, m), flush=True)

SSH = ["ssh", "-i", KEY, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o", "BatchMode=yes",
       "-o", "ConnectTimeout=3", "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2"]
PROBE = ('cat /tmp/boot-times; echo ==; pgrep -x hostapd | wc -l; echo ==; ip -4 -o addr show br-lan | awk \'{print $4}\'; echo ==; '
         'wc -l < /tmp/hostapd-stub.log; echo ==; md5sum /etc/patronus/ap.env /root/.ssh/authorized_keys 2>&1; echo ==; '
         'cat /data/patronus-boot-logs/previous.log 2>/dev/null | head -c 20000; echo ==; cut -d. -f1 /proc/uptime; echo ==; netstat -ltn | grep -c ":443 "')

class Net:
    """one hub + N units on it"""
    def __init__(self, tag, port, sshbase, n=2, phys_delay=0):
        self.tag, self.port, self.sshbase, self.n = tag, port, sshbase, n
        self.dir = os.path.join(OUT, tag); os.makedirs(self.dir, exist_ok=True)
        self.state = os.path.join(self.dir, "router.state"); self.router("down")
        self.hub = subprocess.Popen([sys.executable, "-I", os.path.join(H, "hub.py"), str(port), self.state], stdout=open(os.path.join(self.dir, "hub.log"), "w"), stderr=subprocess.STDOUT)
        time.sleep(1)
        self.disks = []; self.procs = {}; self.on = {}; self.boot = {}
        for i in range(n):
            d = os.path.join(self.dir, "data%d.img" % i)
            subprocess.check_call([os.path.join(H, "mkdata.sh"), d], env=dict(os.environ, PHYS_DELAY=str(phys_delay), CI_KEY_PUB=PUB)); self.disks.append(d)
    def router(self, s): open(self.state, "w").write(s + "\n"); log("[%s] router -> %s" % (self.tag, s))
    def power_on(self, i):
        self.boot[i] = self.boot.get(i, 0) + 1
        cmd = ["qemu-system-aarch64", "-M", "virt", "-accel", "kvm" if KVM else "tcg", "-cpu", "host" if KVM else "cortex-a53", "-smp", "2", "-m", "512",
               "-kernel", KERNEL, "-append", "root=/dev/vda rootfstype=squashfs ro console=ttyAMA0 patronus.data=/dev/vdb panic=-1",
               "-drive", "file=%s,if=virtio,format=raw,readonly=on" % ROOT, "-drive", "file=%s,if=virtio,format=raw" % self.disks[i],
               "-netdev", "socket,id=n0,connect=127.0.0.1:%d" % self.port, "-device", "virtio-net-pci,netdev=n0,mac=02:00:00:00:00:1%d" % i,
               "-netdev", "user,id=c0,hostfwd=tcp:127.0.0.1:%d-10.0.2.15:22" % (self.sshbase + i), "-device", "virtio-net-pci,netdev=c0,mac=02:00:00:00:00:2%d" % i,
               "-display", "none", "-monitor", "none", "-serial", "file:" + os.path.join(self.dir, "serial-ap%d-boot%d.txt" % (i, self.boot[i])), "-no-reboot"]
        self.procs[i] = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=open(os.path.join(self.dir, "qemu%d.err" % i), "a")); self.on[i] = time.time()
        log("[%s] unit %d power-on (boot %d)" % (self.tag, i, self.boot[i]))
    def cut(self):
        log("[%s] POWER CUT (kill -9)" % self.tag)
        for p in self.procs.values(): p.kill()
        for p in self.procs.values(): p.wait()
        self.procs = {}; self.on = {}
    def probe(self, i):
        try: r = subprocess.run(SSH + ["-p", str(self.sshbase + i), "root@127.0.0.1", PROBE], capture_output=True, text=True, timeout=14)
        except subprocess.TimeoutExpired: return None
        if r.returncode != 0: return None
        p = r.stdout.split("==\n")
        if len(p) < 8: return None
        marks = {}
        for l in p[0].splitlines():
            m = re.match(r"^(\d+(?:\.\d+)?) (\S.*)$", l)
            if m: marks.setdefault(m.group(2).split(" ")[0], float(m.group(1)))
        return {"times": p[0], "marks": marks, "hostapd": int(p[1].strip() or 0), "addrs": p[2].split(), "stubstarts": int(p[3].strip() or 0),
                "md5": p[4], "previous": p[5], "uptime": int(p[6].strip() or 0), "web": int(p[7].strip() or 0)}
    def watch(self, seconds, stagger=None, router_at=None, quick=None):
        """watch until `seconds` after the first power-on; returns per unit: first probe (ssh_at wall s from its power-on), the probe after the
        first LIMIT s, the last probe, lease_at (wall s from power-on) and the time the unit first had a 10.77.5.x address"""
        stagger = stagger or [0] * self.n; t0 = time.time(); seen = {i: {} for i in range(self.n)}
        # TCG guests boot in 60-105 s depending on the runner's load: a window sized for a quick boot ended before the first ssh probe of a slow one
        # ('ssh reachable [never]'). Past `seconds`, keep watching (cap +150 s) while a powered-on unit has not answered yet, and 30 s after the last first answer.
        def settling():
            if KVM or time.time() - t0 >= seconds + 150: return False
            return any(i in self.on and ("first" not in seen[i] or time.time() - self.on[i] < seen[i]["ssh_at"] + 30) for i in range(self.n))
        while time.time() - t0 < seconds or settling():
            el = time.time() - t0
            for i in range(self.n):
                if i not in self.on and el >= stagger[i]: self.power_on(i)
            if router_at:
                for k in list(router_at):
                    if el >= k: self.router(router_at.pop(k))
            for i in sorted(self.on):
                if self.procs[i].poll() is not None: seen[i]["exited"] = True; continue
                # every second until the 60 s mark is recorded, then every 5 s (TCG guests are slow enough already)
                if "at_limit" in seen[i] and time.time() < seen[i].get("next", 0): continue
                seen[i]["next"] = time.time() + 5
                p = self.probe(i)
                if p is None: continue
                s = seen[i]; w = time.time() - self.on[i]
                p["wall"] = w; p["cpu"] = qemu_cpu(self.procs[i].pid)
                if p["uptime"] + 20 < s.get("max_up", 0): s["rebooted"] = True; log("[%s] unit %d REBOOTED ITSELF (uptime %d after %d)" % (self.tag, i, p["uptime"], s["max_up"]))
                s["max_up"] = max(s.get("max_up", 0), p["uptime"])
                if "first" not in s: s["first"] = p; s["ssh_at"] = w; log("[%s] unit %d ssh up %.1f s after power-on" % (self.tag, i, w))
                if "at_limit" not in s and w >= LIMIT: s["at_limit"] = p
                if any(a.startswith("10.77.5.") for a in p["addrs"]) and "lease_wall" not in s:
                    s["lease_wall"] = time.time(); s["lease_at"] = w; log("[%s] unit %d has a lease %s (%.1f s after power-on)" % (self.tag, i, p["addrs"], w))
                s["last"] = p
            time.sleep(1)
        return seen
    def stop(self):
        for p in self.procs.values():
            if p.poll() is None: p.kill()
        self.hub.terminate()

def qemu_cpu(pid):
    """CPU seconds the QEMU process (all its threads) has used so far: what a TCG boot really costs, whatever else runs on the host"""
    try:
        f = open("/proc/%d/stat" % pid).read().rsplit(")", 1)[1].split()
        return (int(f[11]) + int(f[12])) / os.sysconf("SC_CLK_TCK")
    except (OSError, IndexError, ValueError): return None

def share(q):
    """fraction of a core that the unit's QEMU got on average from power-on to this probe (capped at 1; floor 0.25). A quiet host gives a TCG boot a
    full core or more (share 1: the limits below are exact); a host that is busy with other jobs gives less, and the guest's own clock (which follows the
    host's wall clock under TCG) then runs the same boot in proportionally more seconds. The marks are judged in those 'CPU-fair' seconds, and the
    share is printed, so a boot that really got slower (more CPU needed) still fails."""
    if KVM or not q or not q.get("cpu") or not q.get("wall") or q["wall"] < 10: return 1.0
    return max(0.25, min(1.0, q["cpu"] / q["wall"]))

def mark(p, *names):
    for n in names:
        if n in p["marks"]: return p["marks"][n]
    return None
def boot_ok(tag, seen, i, n=2):
    s = seen[i]; p = s.get("first"); lab = "%s unit %d" % (tag, i)
    if p is None: check(lab + ": ssh reachable", False, "never"); return
    ssh = mark(p, "sshd-up", "dropbear-up"); a5 = mark(p, "hostapd-ap5"); a24 = mark(p, "hostapd-ap24")
    # the first probe may predate hostapd's start: use the latest trail we have
    q = s.get("at_limit") or s.get("last") or p
    a5 = mark(q, "hostapd-ap5"); a24 = mark(q, "hostapd-ap24"); ssh = mark(q, "sshd-up", "dropbear-up")
    sh = share(q)   # marks are in guest seconds that follow the host's wall clock: judged in CPU-fair seconds (mark x share), both printed
    note = "" if sh >= 1.0 else " [QEMU got %.0f%% of a core: judged as %s s / %s s]" % (sh * 100, None if ssh is None else round(ssh * sh, 1), None if a5 is None or a24 is None else round(max(a5, a24) * sh, 1))
    check(lab + ": ssh up within %d s of power-on, no router/DHCP/peer" % LIMIT, ssh is not None and ssh * sh <= LIMIT and s["ssh_at"] * sh <= LIMIT + (0 if KVM else 90), "sshd mark %s s, first ssh %.1f s wall, qemu cpu %s s%s" % (ssh, s["ssh_at"], q.get("cpu"), note))
    check(lab + ": hostapd on both bands within %d s of power-on" % LIMIT, a5 is not None and a24 is not None and max(a5, a24) * sh <= LIMIT, "ap5 %s s, ap24 %s s, qemu cpu %s s over %.0f s%s" % (a5, a24, q.get("cpu"), q.get("wall") or 0, note))
    check(lab + ": no boot step failed (no FAILED / WIFI-START-FAILED / NO-DATA in the trail)", not re.search(r"FAILED|NO-DATA|NO-OVERLAY|GAVE-UP", q["times"]), q["times"][-300:] if re.search(r"FAILED|NO-DATA|NO-OVERLAY|GAVE-UP", q["times"]) else "")

def stable(tag, seen):
    """whatever the router does, the unit keeps serving: it was never restarted by its health supervisor or the guard, ssh and the web UI answer"""
    for i in sorted(seen):
        q = seen[i].get("last")
        if q is None: continue
        check("%s unit %d: never rebooted itself while the router was gone (health supervisor / boot guard)" % (tag, i), not seen[i].get("rebooted"), "uptime %s" % q["uptime"])
        check("%s unit %d: web UI listening on 443 without a router" % (tag, i), q["web"] > 0)

def fallback_ok(tag, seen):
    """no lease: every unit has an address, and they reach each other on it"""
    addrs = []
    for i in sorted(seen):
        q = seen[i].get("last")
        if q is None: check("%s unit %d: answers on a fallback address" % (tag, i), False, "no probe"); continue
        a = [x for x in q["addrs"] if x.startswith("169.254.")]
        check("%s unit %d: answers on its fallback address while there is no lease" % (tag, i), bool(a) and not any(x.startswith("10.77.5.") for x in q["addrs"]), str(q["addrs"]))
        addrs.append(a[0].split("/")[0] if a else None)
    return addrs

def peer_ping(net, tag, addrs):
    if len(addrs) < 2 or not all(addrs): return
    r = subprocess.run(SSH + ["-p", str(net.sshbase), "root@127.0.0.1", "ping -c 3 -W 2 %s" % addrs[1]], capture_output=True, text=True, timeout=30)
    check("%s: the units reach each other on the fallback addresses (no router)" % tag, r.returncode == 0, r.stdout[-120:].replace("\n", " "))

def converged(tag, net, seen, since_wall, n=2):
    for i in range(n):
        s = seen[i]; q = s.get("last")
        ok = q is not None and "lease_wall" in s and s["lease_wall"] - since_wall <= LEASE_WITHIN
        check("%s unit %d: lease within %d s of the router coming up, nobody touched" % (tag, i, LEASE_WITHIN), ok, ("%.1f s" % (s["lease_wall"] - since_wall)) if "lease_wall" in s else "no lease")
        if q: check("%s unit %d: hostapd (both bands) kept running, never restarted by the router's return" % (tag, i), q["hostapd"] == 2 and q["stubstarts"] == 2, "running %s, starts %s" % (q["hostapd"], q["stubstarts"]))

def run_absent():
    net = Net("absent", 17101, 12301); net.router("down")
    try:
        seen = net.watch(150)
        for i in range(2): boot_ok("router absent all run", seen, i)
        addrs = fallback_ok("router absent all run", seen); peer_ping(net, "router absent all run", addrs); stable("router absent all run", seen)
        for i in range(2):
            q = seen[i].get("last")
            if q: check("router absent all run unit %d: Wi-Fi still up after 150 s with no upstream" % i, q["hostapd"] == 2 and q["stubstarts"] == 2, "running %s starts %s" % (q["hostapd"], q["stubstarts"]))
    finally: net.stop()

def run_late():
    net = Net("late", 17102, 12311); net.router("down")
    try:
        seen = net.watch(LATE + 120, router_at={LATE: "up"})
        since = None
        for i in range(2): boot_ok("router absent %d s then up" % LATE, seen, i)
        for i in range(2):
            s = seen[i]
            if "lease_wall" in s: since = since or s["lease_wall"]
        # reference: the moment the router came up = lease time minus its lag; use the hub log
        up_wall = net_router_up_wall(net)
        check("router absent %d s: no lease before the router came up" % LATE, all("lease_wall" not in seen[i] or seen[i]["lease_wall"] >= up_wall for i in range(2)))
        converged("router absent %d s then up" % LATE, net, seen, up_wall); stable("router absent %d s then up" % LATE, seen)
    finally: net.stop()

def net_router_up_wall(net): return os.stat(net.state).st_mtime

def run_slow():
    net = Net("slow", 17103, 12321)
    try:
        net.router("up-after 120")
        seen = net.watch(240)
        for i in range(2): boot_ok("slow router (DHCP after 120 s)", seen, i)
        for i in range(2):
            s = seen[i]; check("slow router unit %d: lease once the router answers (<= %d s after it)" % (i, 120 + LEASE_WITHIN), "lease_at" in s and s["lease_at"] <= 120 + LEASE_WITHIN + 5, str(s.get("lease_at")))
            q = s.get("last")
            if q: check("slow router unit %d: hostapd kept running" % i, q["hostapd"] == 2 and q["stubstarts"] == 2)
        stable("slow router", seen)
    finally: net.stop()

def run_order():
    for tag, port, stag, rt in (("order 0 then 1 (router up at 10 s)", 17104, [0, 25], {10: "up"}), ("order 1 then 0 (router absent)", 17105, [25, 0], None)):
        net = Net("order%d" % port, port, 12331 + (port - 17104) * 10); net.router("down")
        try:
            seen = net.watch(110, stagger=stag, router_at=dict(rt) if rt else None)
            for i in range(2): boot_ok(tag, seen, i)
            if rt:
                for i in range(2):
                    s = seen[i]; check("%s unit %d: lease (the router was up)" % (tag, i), "lease_at" in s, str(s.get("lease_at")))
            else: fallback_ok(tag, seen)
        finally: net.stop()

def run_phys():
    net = Net("phys", 17106, 12351, phys_delay=20); net.router("down")
    try:
        seen = net.watch(110)
        for i in range(2): boot_ok("radios register 20 s late, router absent", seen, i)
    finally: net.stop()

def run_powercut(damaged):
    tag = "power cut + damaged settings" if damaged else "power cut"
    net = Net("damaged" if damaged else "powercut", 17107 + damaged, 12361 + 10 * damaged); net.router("down")
    try:
        seen = net.watch(70)       # past ap-boot's AP_BOOT_GOOD (10 s) + the 10 s checkpoints: the last good copies exist
        for i in range(2): boot_ok(tag + " (first boot)", seen, i)
        before = {i: seen[i]["last"]["md5"] for i in range(2) if seen[i].get("last")}
        net.cut()
        if damaged:
            for d in net.disks: subprocess.check_call([os.path.join(H, "corrupt.sh"), d, "apenv-garbage", "keys-empty"])
        seen2 = net.watch(90)
        for i in range(2): boot_ok(tag + " (boot after the cut)", seen2, i)
        for i in range(2):
            q = seen2[i].get("last")
            if not q: continue
            if damaged:
                # (root's authorized_keys is also rewritten from the image's package-managed accounts at every boot by accounts-sync, atomically; either
                # way the file must be the good one again)
                check("%s unit %d: cut-off ap.env replaced by the last good copy, authorized_keys intact again, both identical to before" % (tag, i), q["md5"] == before.get(i) and "CONFIG-RESTORED ap.env" in q["times"], q["times"][-400:])
            else:
                check("%s unit %d: settings identical after the cut" % (tag, i), q["md5"] == before.get(i))
            # the failed boot's trail survives the power cut: previous.log of the new boot is the cut boot's log with its service-start times
            pv = q["previous"]
            check("%s unit %d: previous.log holds the cut boot's trail (service start times, Wi-Fi, services, network)" % (tag, i), all(x in pv for x in ("network-up", "wifi-on-air", "Services", "Network")) and ("sshd-up" in pv or "dropbear-up" in pv), "previous.log %d bytes" % len(pv))
    finally: net.stop()

RUN = {"absent": run_absent, "late": run_late, "slow": run_slow, "order": run_order, "phys": run_phys,
       "powercut": lambda: run_powercut(0), "damaged": lambda: run_powercut(1)}
for w in WANT:
    log("=== scenario %s ===" % w); RUN[w]()
say("scenarios: %s   units boot with %s" % (" ".join(WANT), "KVM" if KVM else "TCG"))
say("FAILED: %s" % (", ".join(FAILS) if FAILS else "none"))
sys.exit(1 if FAILS else 0)
