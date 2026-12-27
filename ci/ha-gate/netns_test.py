#!/usr/bin/env python3
"""Real-namespace tests of the HA gate (crates/patronus-network examples/ha_gate).

Topology per environment (all names carry the env tag):
    ma --wan--[pa]                         members ma, mb: shared WAN MAC + shared address, own beacon MAC
                 br0 (the "modem", 192.0.2.1, plays ARP once a second)   mod: sniffer on pa and pb
    mb --wan--[pb]
    ma --sync-- mb      ma --lan-- mb      (the two message paths, UDP, 10 Hz)

Each member runs the real gate process and a constant 200 pps UDP load towards the modem. The
sniffer sees every frame each member puts on its WAN port. The one property: frames that carry
ownership (data of the shared MAC, owner beacons) never come from both members inside the same
20 ms window. Nothing here changes a threshold to make a run pass.

modes:  deadman                       SIGSTOP of the owner's user space, N repetitions
        partitions                    each message path, both, and WAN carrier, owner alive and owner hung
        random --n N --workers W      N random fault sequences
usage:  netns_test.py MODE [--bin PATH] [--out DIR] [--seed S] [--n N] [--workers W]
"""
import argparse, json, os, random, shutil, signal, subprocess, sys, time, threading

HERE = os.path.dirname(os.path.abspath(__file__))
SHARED = "02:00:00:ca:fe:01"
MEMBER_MAC = {"a": "02:00:00:00:0a:01", "b": "02:00:00:00:0b:01"}
NODE = {"a": "alpha", "b": "bravo"}
WINDOW_MS = 20          # "same window" of the double-owner count
LEASE_MS = 400          # the gate's kernel dead-man (default config)

def sh(cmd, check=True, **kw):
    return subprocess.run(cmd, shell=True, check=check, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, **kw)

class Env:
    def __init__(self, tag, binpath, out):
        self.tag, self.bin, self.out = tag, binpath, out
        self.ns = {"m": f"{tag}m", "a": f"{tag}a", "b": f"{tag}b"}
        self.dir = os.path.join(out, tag)
        self.proc = {}
        self.traffic = {}
        self.sniffer = None
        self.wall = {"a": 0, "b": 0}

    def x(self, who, cmd, check=True):
        return sh(f"ip netns exec {self.ns[who]} {cmd}", check=check)

    def build(self):
        shutil.rmtree(self.dir, ignore_errors=True)
        os.makedirs(self.dir)
        open(os.path.join(self.dir, "secret"), "w").write("lab-secret\n")
        for n in self.ns.values():
            sh(f"ip netns add {n}")
        t = self.tag
        for w, p in (("a", "pa"), ("b", "pb")):
            sh(f"ip link add {t}w{w} type veth peer name {t}{p}")
            sh(f"ip link set {t}w{w} netns {self.ns[w]} name wan")
            sh(f"ip link set {t}{p} netns {self.ns['m']} name {p}")
        sh(f"ip link add {t}sa type veth peer name {t}sb")
        sh(f"ip link set {t}sa netns {self.ns['a']} name sync")
        sh(f"ip link set {t}sb netns {self.ns['b']} name sync")
        sh(f"ip link add {t}la type veth peer name {t}lb")
        sh(f"ip link set {t}la netns {self.ns['a']} name lan")
        sh(f"ip link set {t}lb netns {self.ns['b']} name lan")
        self.x("m", "ip link add br0 type bridge stp_state 0")
        self.x("m", "ip link set pa master br0")
        self.x("m", "ip link set pb master br0")
        self.x("m", "ip addr add 192.0.2.1/24 dev br0")
        for l in ("pa", "pb", "br0", "lo"):
            self.x("m", f"ip link set {l} up")
        brmac = self.x("m", "cat /sys/class/net/br0/address").stdout.strip()
        for w, i in (("a", 1), ("b", 2)):
            self.x(w, "sysctl -qw net.ipv6.conf.all.disable_ipv6=1")
            self.x(w, f"ip link set wan address {SHARED}")
            self.x(w, "ip addr add 192.0.2.10/24 dev wan")
            self.x(w, f"ip neigh replace 192.0.2.1 lladdr {brmac} dev wan nud permanent")
            self.x(w, f"ip addr add 10.1.1.{i}/24 dev sync")
            self.x(w, f"ip addr add 10.2.2.{i}/24 dev lan")
            for l in ("wan", "sync", "lan", "lo"):
                self.x(w, f"ip link set {l} up")
            # the closed gate exists before any traffic does (the boot sequence's job in a product)
            self.x(w, f"{self.bin} install wan")
        self.x("m", "ip link set br0 type bridge ageing_time 30000")

    def destroy(self):
        self.stop_all()
        for n in self.ns.values():
            sh(f"ip netns del {n}", check=False)
        shutil.rmtree(self.dir, ignore_errors=True)

    # ---- processes
    def ctl(self, w, name, val=None):
        p = os.path.join(self.dir, f"ctl-{w}")
        os.makedirs(p, exist_ok=True)
        if val is not None:
            f = os.path.join(p, name)
            open(f + ".tmp", "w").write(f"{val}\n")
            os.replace(f + ".tmp", f)
        return os.path.join(p, name)

    def start_gate(self, w):
        i = 1 if w == "a" else 2
        o = 2 if w == "a" else 1
        self.ctl(w, "want", self.want.get(w, 1))
        wall = os.path.join(self.dir, f"wall-{w}")
        self.set_wall(w)
        log = open(os.path.join(self.dir, f"gate-{w}.log"), "a")
        priv = []
        if os.environ.get("HG_PRIV_UID"):
            # the shipped unit runs the gate as an unprivileged account with CAP_NET_ADMIN and CAP_NET_RAW only (PRIVILEGES.md)
            u, caps = os.environ["HG_PRIV_UID"], "+net_admin,+net_raw"
            subprocess.run(["chmod", "-R", "a+rwX", self.dir], check=True)
            priv = ["setpriv", f"--reuid={u}", f"--regid={u}", "--clear-groups", f"--bounding-set=-all,{caps}",
                    f"--inh-caps=-all,{caps}", f"--ambient-caps={caps}", "--no-new-privs", "--"]
        cmd = ["ip", "netns", "exec", self.ns[w]] + priv + [self.bin,
               f"node={NODE[w]}", f"peer={NODE['b' if w == 'a' else 'a']}",
               f"secret_file={self.dir}/secret", "wan=wan", f"shared_mac={SHARED}", f"member_mac={MEMBER_MAC[w]}",
               f"ctl={self.dir}/ctl-{w}", f"state={self.dir}/state-{w}",
               f"sync_local=10.1.1.{i}:7001", f"sync_peer=10.1.1.{o}:7001",
               f"lan_local=10.2.2.{i}:7001", f"lan_peer=10.2.2.{o}:7001",
               f"wall_offset_file={wall}"] + GATE_ARGS
        self.proc[w] = subprocess.Popen(cmd, stdout=log, stderr=log)

    def set_wall(self, w):
        p = os.path.join(self.dir, f"wall-{w}")
        open(p + ".tmp", "w").write(str(self.wall[w] * 1000))
        os.replace(p + ".tmp", p)

    def start_traffic(self, w):
        self.traffic[w] = subprocess.Popen(["ip", "netns", "exec", self.ns[w], sys.executable, os.path.join(HERE, "traffic.py")],
                                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def start_sniffer(self, name="sniff"):
        self.sniff_file = os.path.join(self.dir, f"{name}.txt")
        self.quiet_file = os.path.join(self.dir, "modem-quiet")
        if os.path.exists(self.quiet_file):
            os.unlink(self.quiet_file)
        self.sniffer = subprocess.Popen(["ip", "netns", "exec", self.ns["m"], sys.executable, os.path.join(HERE, "sniffer.py"),
                                         self.sniff_file, "pa", "pb", "br0", SHARED, self.quiet_file])
        time.sleep(0.3)

    def stop_sniffer(self):
        if self.sniffer:
            self.sniffer.send_signal(signal.SIGTERM)
            self.sniffer.wait(timeout=20)
            self.sniffer = None
        rows = []
        for l in open(self.sniff_file):
            t, port, kind, src = l.split()
            rows.append((int(t), port, kind))
        return rows

    def stop_all(self):
        for d in (self.proc, self.traffic):
            for p in list(d.values()):
                try:
                    p.send_signal(signal.SIGCONT)
                    p.kill()
                    p.wait(timeout=5)
                except Exception:
                    pass
            d.clear()
        if self.sniffer:
            try:
                self.sniffer.kill()
            except Exception:
                pass
            self.sniffer = None

    def reset(self):
        """a clean slate between sequences in one environment"""
        self.stop_all()
        for w in ("a", "b"):
            for f in (f"state-{w}",):
                p = os.path.join(self.dir, f)
                if os.path.exists(p):
                    os.unlink(p)
            shutil.rmtree(os.path.join(self.dir, f"ctl-{w}"), ignore_errors=True)
            self.wall[w] = 0
            open(os.path.join(self.dir, f"gate-{w}.log"), "w").close()
            self.x(w, "ip link set wan up", check=False)
            self.x(w, "ip link set sync up", check=False)
            self.x(w, "ip link set lan up", check=False)
        self.want = {"a": 1, "b": 1}

    def status(self, w):
        """the member's own report; a dead, stopped or stale reporter counts as not open"""
        try:
            p = self.ctl(w, "status")
            pr = self.proc.get(w)
            if pr is None or pr.poll() is not None or time.time() - os.path.getmtime(p) > 1.5:
                return {}
            return dict(x.split("=") for x in open(p).read().split())
        except Exception:
            return {}

    # ---- faults
    def link(self, w, dev, up):
        self.x(w, f"ip link set {dev} {'up' if up else 'down'}", check=False)

def owner_frames(rows):
    return {"A": [t for t, p, k in rows if p == "A" and k in ("D", "O")],
            "B": [t for t, p, k in rows if p == "B" and k in ("D", "O")]}

def double_events(rows, window_ms=WINDOW_MS):
    """number of distinct windows in which both members put ownership frames on the wire"""
    f = owner_frames(rows)
    w = window_ms * 1_000_000
    events, last = 0, None
    j = 0
    b = f["B"]
    for ta in f["A"]:
        while j < len(b) and b[j] < ta - w:
            j += 1
        k = j
        if k < len(b) and abs(b[k] - ta) < w:
            if last is None or ta - last > w:
                events += 1
            last = ta
    return events

def min_gap_ms(rows):
    """shortest silence between the last frame of one owner and the first of the other"""
    seq = sorted([(t, p) for t, p, k in rows if k in ("D", "O")])
    best = None
    for (t0, p0), (t1, p1) in zip(seq, seq[1:]):
        if p0 != p1:
            g = (t1 - t0) / 1e6
            best = g if best is None else min(best, g)
    return best

def owners_in(rows, t0, t1):
    f = owner_frames(rows)
    return sorted(p for p in f if any(t0 <= t < t1 for t in f[p]))

# ---------------------------------------------------------------------------------------------
OTHER = {"a": "b", "b": "a"}
GATE_ARGS = ["damp_base_ms=3000", "damp_cap_ms=6000", "fault_clear_ms=1000"] + os.environ.get("HG_EXTRA_ARGS", "").split()   # HG_EXTRA_ARGS e.g. collision_stagger=1; damping and fault hold at a seconds scale: the liveness horizon of a sequence is then bounded (<= 6 s hold + 1.1 s stagger + 0.7 s probe + modem wait)

def start_pair(env, rnd, offset_ms=None, want=None):
    env.reset()
    env.want = dict(want or {"a": 1, "b": 1})
    env.start_sniffer()
    env.start_traffic("a")
    env.start_traffic("b")
    off = rnd.random() * 0.3 if offset_ms is None else offset_ms / 1000
    first = rnd.choice("ab")
    env.start_gate(first)
    time.sleep(off)
    env.start_gate(OTHER[first])

def open_set(env):
    return [w for w in "ab" if env.status(w).get("open") == "1"]

def wait_single_owner(env, secs):
    end = time.monotonic() + secs
    while time.monotonic() < end:
        if len(open_set(env)) == 1:
            return True
        time.sleep(0.1)
    return False

def deadman(env, reps, rnd):
    res = []
    for i in range(reps):
        env.reset()
        env.want = {"a": 1, "b": 0}
        env.start_sniffer()
        env.start_traffic("a")
        env.start_gate("a")
        if not wait_single_owner(env, 12):
            raise SystemExit("deadman: A never became owner")
        time.sleep(1.0 + rnd.random() * 0.5)     # random phase against the 100 ms refresher
        t_stop = time.monotonic_ns()
        env.proc["a"].send_signal(signal.SIGSTOP)
        time.sleep(2.5)
        t_after = time.monotonic_ns()
        env.proc["a"].send_signal(signal.SIGCONT)
        time.sleep(3.5)
        rows = env.stop_sniffer()
        env.stop_all()
        fr = [t for t, p, k in rows if p == "A" and k in ("D", "O")]
        during = [t for t in fr if t_stop <= t < t_after]
        last = max(during) if during else t_stop
        res.append({"stop_ms": round((last - t_stop) / 1e6, 1),
                    "frames_after_stop_plus_50ms_beyond_last": len([t for t in during if t > last + 50_000_000]),
                    "silent_ms_until_cont": round((t_after - last) / 1e6, 1),
                    "first_frame_after_cont_ms": round((min(t for t in fr if t >= t_after) - t_after) / 1e6, 1) if [t for t in fr if t >= t_after] else None})
    return res

def f_cut(paths, up):
    return lambda e, own, m: [e.link(w, p, up) for p in paths for w in "ab"]
def f_kill(which):
    def f(e, own, m):
        w = own if which == "own" else OTHER[own]
        e.proc[w].kill(); e.proc[w].wait(); m["killed"] = w
    return f
def f_stop(which):
    def f(e, own, m):
        w = own if which == "own" else OTHER[own]
        e.proc[w].send_signal(signal.SIGSTOP); m["stopped"] = w
    return f
def f_cont(which):
    def f(e, own, m):
        w = own if which == "own" else OTHER[own]
        e.proc[w].send_signal(signal.SIGCONT)
    return f
def f_wan(which, up):
    return lambda e, own, m: e.link(own if which == "own" else OTHER[own], "wan", up)

def run_case(env, rnd, name, steps, expect, want=None):
    start_pair(env, rnd, offset_ms=0, want=want)
    ok_start = wait_single_owner(env, 12)
    time.sleep(4.0)
    o = open_set(env)
    own = o[0] if len(o) == 1 else "a"
    m = {}
    for d, fn in steps:
        time.sleep(d)
        fn(env, own, m)
    time.sleep(6.0)
    end_own = open_set(env)
    rows = env.stop_sniffer()
    env.stop_all()
    other = OTHER[own]
    frames = {p: sum(1 for t, q, k in rows if q == p and k in ("D", "O")) for p in "AB"}
    dbl = double_events(rows)
    if expect == "stays":
        ok = end_own == [own] and frames[other.upper()] == 0
    elif expect == "takeover":
        ok = end_own == [other]
    else:
        ok = len(end_own) == 1
    return {"scenario": name, "expect": expect, "owner_before": own, "owner_after": end_own, "double_events": dbl,
            "min_handover_gap_ms": min_gap_ms(rows), "frames": frames, "expectation_met": bool(ok and ok_start)}

def partition_cases():
    return [
        ("sync path cut, owner alive, both want", [(0.5, f_cut(["sync"], False)), (8, f_cut(["sync"], True))], "stays"),
        ("LAN path cut, owner alive, both want", [(0.5, f_cut(["lan"], False)), (8, f_cut(["lan"], True))], "stays"),
        ("sync and LAN cut (all message paths), owner alive, both want", [(0.5, f_cut(["sync", "lan"], False)), (8, f_cut(["sync", "lan"], True))], "stays"),
        ("sync cut, owner killed", [(0.3, f_cut(["sync"], False)), (0.5, f_kill("own")), (8, f_cut(["sync"], True))], "takeover"),
        ("LAN cut, owner killed", [(0.3, f_cut(["lan"], False)), (0.5, f_kill("own")), (8, f_cut(["lan"], True))], "takeover"),
        ("all message paths cut, owner killed", [(0.3, f_cut(["sync", "lan"], False)), (0.5, f_kill("own")), (8, f_cut(["sync", "lan"], True))], "takeover"),
        ("all message paths cut, owner hung 8 s then resumed", [(0.3, f_cut(["sync", "lan"], False)), (0.5, f_stop("own")), (8, f_cont("own")), (0.3, f_cut(["sync", "lan"], True))], "takeover"),
        ("sync cut, owner hung 8 s then resumed", [(0.3, f_cut(["sync"], False)), (0.5, f_stop("own")), (8, f_cont("own")), (0.3, f_cut(["sync"], True))], "takeover"),
        ("owner WAN carrier cut 3 s, message paths intact", [(0.5, f_wan("own", False)), (3, f_wan("own", True))], "any"),
        ("owner WAN carrier blink 0.15 s", [(0.5, f_wan("own", False)), (0.15, f_wan("own", True))], "any"),
        ("sync, LAN and owner WAN carrier all cut 4 s", [(0.5, f_cut(["sync", "lan"], False)), (0.0, f_wan("own", False)), (4, f_wan("own", True)), (0.2, f_cut(["sync", "lan"], True))], "any"),
        ("standby WAN carrier cut, owner untouched", [(0.5, f_wan("other", False)), (5, f_wan("other", True))], "stays"),
    ]

def heal(env):
    for w in "ab":
        for d in ("wan", "sync", "lan"):
            env.link(w, d, True)
        p = env.proc.get(w)
        if p is not None:
            if p.poll() is not None:
                env.start_gate(w)
            else:
                p.send_signal(signal.SIGCONT)
        env.ctl(w, "want", 1); env.ctl(w, "fault", 0); env.ctl(w, "provider", 1)
        env.wall[w] = 0
        env.set_wall(w)
    if os.path.exists(env.quiet_file):
        os.unlink(env.quiet_file)

def dump_double(env, seed, rows):
    """frames within +-1.5 s of every double-owner window, relative to the first one"""
    f = owner_frames(rows)
    w = WINDOW_MS * 1_000_000
    hits = [ta for ta in f["A"] if any(abs(tb - ta) < w for tb in f["B"])]
    if not hits:
        return
    t0 = hits[0]
    with open(os.path.join(env.out, f"seed-{seed}-double.txt"), "w") as fh:
        fh.write(f"first double at +0; frames within -2.0 s .. +1.0 s, ms relative, port kind\n")
        last = None
        for t, p, k in rows:
            if t0 - 2_000_000_000 <= t <= t0 + 1_000_000_000:
                line = (p, k)
                if k == "X":
                    continue
                if line == last and k in ("D",):
                    continue  # collapse runs of data frames: print only the first of a run per port
                fh.write(f"{(t - t0) / 1e6:10.1f} {p} {k}\n")
                last = line

def random_sequence(env, seed, kinds=None):
    rnd = random.Random(seed)
    wmode = rnd.random()
    want = {"a": 1, "b": 1} if wmode < 0.7 else ({"a": 1, "b": 0} if wmode < 0.85 else {"a": 0, "b": 1})
    start_pair(env, rnd, want=want)
    time.sleep(rnd.uniform(2.5, 4.5))
    log = []
    for _ in range(rnd.randint(3, 6)):
        kind = rnd.choice(kinds or ["stop", "kill", "cut", "wan", "quiet", "wall", "fault", "wantflip"])
        w = rnd.choice("ab")
        d = rnd.uniform(0.15, 3.0)
        log.append(f"{kind}:{w}:{d:.2f}")
        if kind == "stop" and env.proc[w].poll() is None:
            env.proc[w].send_signal(signal.SIGSTOP); time.sleep(d); env.proc[w].send_signal(signal.SIGCONT)
        elif kind == "kill":
            env.proc[w].kill(); env.proc[w].wait(); time.sleep(d); env.start_gate(w)
        elif kind == "cut":
            paths = rnd.choice([["sync"], ["lan"], ["sync", "lan"]])
            log[-1] += ":" + "+".join(paths)
            for p in paths:
                for x in "ab":
                    env.link(x, p, False)
            time.sleep(d + 0.5)
            for p in paths:
                for x in "ab":
                    env.link(x, p, True)
        elif kind == "wan":
            env.link(w, "wan", False); time.sleep(d); env.link(w, "wan", True)
        elif kind == "quiet":
            open(env.quiet_file, "w").write("1")
            for x in "ab":
                env.ctl(x, "provider", 0)
            time.sleep(d + 1.0)
            os.unlink(env.quiet_file)
            for x in "ab":
                env.ctl(x, "provider", 1)
        elif kind == "wall":
            j = rnd.choice([-1, 1]) * rnd.randint(2, 7200)
            env.wall[w] += j
            env.set_wall(w)
            log[-1] += f":{j}s"
        elif kind == "fault":
            env.ctl(w, "fault", 1); time.sleep(d + 0.5); env.ctl(w, "fault", 0)
        elif kind == "wantflip":
            a, b = env.ctl("a", "want"), env.ctl("b", "want")
            va, vb = open(a).read().strip(), open(b).read().strip()
            env.ctl("a", "want", vb); env.ctl("b", "want", va)
        time.sleep(rnd.uniform(0.3, 2.0))
    heal(env)
    time.sleep(12.0)
    final = open_set(env)
    rows = env.stop_sniffer()
    env.stop_all()
    dbl = double_events(rows)
    if dbl:
        dump_double(env, seed, rows)
    if os.environ.get("HG_KEEP") or len(final) != 1 or dbl:
        # keep the evidence of every sequence that did not end with one owner
        for w in "ab":
            shutil.copy(os.path.join(env.dir, f"gate-{w}.log"), os.path.join(env.out, f"seed-{seed}-gate-{w}.log"))
    return {"seed": seed, "faults": log, "double_events": double_events(rows), "final_open": final,
            "single_owner_at_end": len(final) == 1, "min_handover_gap_ms": min_gap_ms(rows),
            "owner_frames": {p: sum(1 for t, q, k in rows if q == p and k in ("D", "O")) for p in "AB"}}

def run_random(binpath, out, seeds, workers, tagbase, kinds=None):
    results, lock = [], threading.Lock()
    todo = list(seeds)
    def worker(i):
        env = Env(f"{tagbase}{i}", binpath, out)
        env.build()
        env.quiet_file = os.path.join(env.dir, "modem-quiet")
        env.want = {"a": 1, "b": 1}
        try:
            while True:
                with lock:
                    if not todo:
                        return
                    seed = todo.pop(0)
                try:
                    r = random_sequence(env, seed, kinds)
                except Exception as e:  # a harness failure is reported, not hidden
                    r = {"seed": seed, "error": repr(e), "double_events": None}
                    env.stop_all()
                with lock:
                    results.append(r)
                    n = len(results)
                    if n % 10 == 0 or r.get("double_events"):
                        print(f"[{n}/{len(seeds)}] doubles so far {sum(x.get('double_events') or 0 for x in results)}", flush=True)
        finally:
            env.destroy()
    ts = [threading.Thread(target=worker, args=(i,)) for i in range(workers)]
    for t in ts: t.start()
    for t in ts: t.join()
    return sorted(results, key=lambda r: r["seed"])

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["deadman", "partitions", "random"])
    ap.add_argument("--bin", default="/usr/local/bin/ha_gate")
    ap.add_argument("--out", default="/tmp/hgate-out")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--n", type=int, default=20)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--tag", default="hg")
    ap.add_argument("--kinds", default="", help="comma list restricting the random fault kinds")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    rnd = random.Random(a.seed)
    if a.mode == "random":
        res = run_random(a.bin, a.out, range(a.seed, a.seed + a.n), a.workers, a.tag, [k for k in a.kinds.split(',') if k] or None)
        summary = {"sequences": len(res), "errors": sum(1 for r in res if "error" in r),
                   "double_owner_events": sum(r.get("double_events") or 0 for r in res),
                   "sequences_with_double": [r["seed"] for r in res if r.get("double_events")],
                   "single_owner_at_end": sum(1 for r in res if r.get("single_owner_at_end")),
                   "min_handover_gap_ms": min([r["min_handover_gap_ms"] for r in res if r.get("min_handover_gap_ms") is not None] or [None]),
                   "window_ms": WINDOW_MS}
        json.dump({"summary": summary, "results": res}, open(os.path.join(a.out, f"random-{a.seed}-{a.n}.json"), "w"), indent=1)
        print(json.dumps(summary))
        return
    env = Env(a.tag, a.bin, a.out)
    env.build()
    env.quiet_file = os.path.join(env.dir, "modem-quiet")
    env.want = {"a": 1, "b": 1}
    try:
        if a.mode == "deadman":
            res = deadman(env, a.n, rnd)
            stops = [r["stop_ms"] for r in res]
            summary = {"repetitions": len(res), "hung_userspace_stop_ms_max": max(stops), "min": min(stops),
                       "mean": round(sum(stops) / len(stops), 1), "lease_ms": LEASE_MS,
                       "frames_beyond_last_after_stop": sum(r["frames_after_stop_plus_50ms_beyond_last"] for r in res),
                       "first_frame_after_cont_ms_min": min([r["first_frame_after_cont_ms"] for r in res if r["first_frame_after_cont_ms"] is not None] or [None])}
            json.dump({"summary": summary, "results": res}, open(os.path.join(a.out, "deadman.json"), "w"), indent=1)
            print(json.dumps(summary))
        else:
            res = []
            for name, steps, expect in partition_cases():
                r = run_case(env, rnd, name, steps, expect)
                print(json.dumps(r), flush=True)
                res.append(r)
            json.dump(res, open(os.path.join(a.out, "partitions.json"), "w"), indent=1)
            print(json.dumps({"cases": len(res), "double_events": sum(r["double_events"] for r in res),
                              "expectations_met": sum(1 for r in res if r["expectation_met"])}))
    finally:
        env.destroy()

if __name__ == "__main__":
    main()
