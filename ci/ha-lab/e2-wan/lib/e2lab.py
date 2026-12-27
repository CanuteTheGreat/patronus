#!/usr/bin/env python3
"""E2 experiment driver (WAN lease adoption). Run inside the lab container (see ../run.sh).

  e2lab.py golden  WORK                      bring up A with real dhcpcd, keep its lease files + the modem's bindings
  e2lab.py one     WORK VARIANT ARM [IDX]    one run (debugging)
  e2lab.py matrix  WORK OUT RUNS [--workers N] [--variants a,b] : the experiment; writes OUT/evidence/... and OUT/summary.json
"""
import json
import os
import random
import shutil
import signal
import statistics
import sys
import time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lab import Lab, run, WAN_MAC, INET4, INET6  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
OWN_MAC = "02:e2:00:00:00:98"
# The slow profile is an ASSUMPTION, not a capture: the r16 captures hold no real-modem frames (see result.md).
SLOW = {"v4_delay": 1.5, "v6_delay": 2.5, "ra_period": 10, "rs_reply": 3.0}
VARIANTS = {
    "slow-ok":              dict(modem={}, arms=["adopt", "current", "current-cold", "adopt-v2"]),
    "refuse-until-confirm": dict(modem={"revalidate": True}, arms=["adopt", "current", "adopt-v2"]),
    "nak":                  dict(modem={"forget_v4": True, "forget_v6": "all"}, arms=["adopt", "current", "adopt-v2"]),
    "new-address":          dict(modem={"forget_v4": True, "new_address": True}, arms=["adopt", "current", "adopt-v2"]),
    "mac-lock":             dict(modem={"mac_lock": WAN_MAC}, arms=["adopt", "current", "adopt-ownmac"]),
    "rare-ra":              dict(modem={"ra_period": 60, "rs_reply": None}, arms=["adopt", "current", "adopt-v2"]),
    "forget-pd":            dict(modem={"forget_v6": "pd"}, arms=["adopt", "current", "adopt-v2"]),
}
CAP = {"adopt-ownmac": 25.0}
DEFAULT_CAP = 150.0
SETTLE = 4.5


def read_json(p, default=None):
    try:
        return json.load(open(p))
    except Exception:
        return default


def wait_for(path, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        if os.path.exists(path):
            return True
        time.sleep(0.05)
    return False


def dhcpcd_conf(lab):
    open(lab.w + "/dhcpcd.conf", "w").write(
        "duid\nnohook resolv.conf, hostname, ntp.conf, yp.conf\nnoipv4ll\ninterface wan0\n  ia_na 1\n  ia_pd 1 lan0/0/64\n")


def modem_cfg(lab, extra, seed=None):
    c = {"log": lab.w + "/modem.log", "ctl": lab.w + "/modem.ctl", "ready": lab.w + "/modem.ready", "seed": seed}
    c.update(extra)
    return c


def modemctl(lab, *cmd):
    import socket
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    me = lab.w + "/modemctl.%d" % os.getpid()
    if os.path.exists(me):
        os.unlink(me)
    s.bind(me)
    s.settimeout(5)
    s.sendto(" ".join(cmd).encode(), lab.w + "/modem.ctl")
    s.recv(16)
    os.unlink(me)


def start_modem(lab, extra, seed=None):
    lab.spawn("isp", ["python3", HERE + "/modem.py", json.dumps(modem_cfg(lab, extra, seed))], "modem.out")
    if not wait_for(lab.w + "/modem.ready", 10):
        raise RuntimeError("modem did not start: " + open(lab.w + "/modem.out").read()[-500:])
    time.sleep(0.2)


# ---------------------------------------------------------------- golden
def golden(work):
    g = os.path.join(work, "golden")
    shutil.rmtree(g, ignore_errors=True)
    os.makedirs(g)
    lab = Lab(0, work)
    try:
        lab.build()
        start_modem(lab, {"v4_delay": 0.3, "v6_delay": 0.3, "ra_period": 3, "rs_reply": 0.5})
        dhcpcd_conf(lab)
        lab.ipb("a", ["link set lan0 up", "link set wan0 up"])
        lab.spawn_private("a", ["dhcpcd", "-B", "-f", lab.w + "/dhcpcd.conf", "-j", lab.w + "/dhcpcd.log", "wan0"], "a", "dhcpcd.out")
        ok = False
        for _ in range(60):
            time.sleep(0.5)
            o = lab.x("a", "ip -4 route show default").stdout + lab.x("a", "ip -6 route show default").stdout
            if "198.51.100.1" in o and "fe80::1" in o and os.path.exists(lab.db("a") + "/wan0.lease6"):
                ok = True
                break
        if not ok:
            raise RuntimeError("golden bring-up failed: " + open(lab.w + "/dhcpcd.log").read()[-1500:])
        time.sleep(1)
        modemctl(lab, "dump", g + "/modem-state.json")
        shutil.copytree(lab.db("a"), g + "/db", copy_function=shutil.copy2)
        r6 = lab.x("a", "ip -6 route show default").stdout.split()
        json.dump({"ra_src": r6[r6.index("via") + 1], "ra_prefix": "2001:db8:a::/64"}, open(g + "/db/ra.json", "w"))
        shutil.copy(lab.w + "/dhcpcd.log", g + "/golden-a-dhcpcd.log")
        shutil.copy(lab.w + "/modem.log", g + "/golden-modem.log")
        print("golden ok:", os.listdir(g + "/db"))
    finally:
        lab.destroy()


# ------------------------------------------------------------------ run
def lease_fixture(work):
    return {"ip4": "198.51.100.10", "plen4": 24, "router4": "198.51.100.1", "na6": "2001:db8:a::10",
            "ra_prefix": "2001:db8:a::/64", "ra_src": "fe80::1"}


def run_one(work, labid, variant, arm, idx, outdir=None, keep_logs=False):
    V = VARIANTS[variant]
    rng = random.Random("%s/%s/%d" % (variant, arm, idx))
    prof = dict(SLOW)
    prof["v4_delay"] = SLOW["v4_delay"] * rng.uniform(0.5, 1.5)
    prof["v6_delay"] = SLOW["v6_delay"] * rng.uniform(0.5, 1.5)
    prof["ra_phase"] = rng.uniform(0, prof["ra_period"])
    mcfg = dict(prof)
    mcfg.update(V["modem"])
    if "ra_period" in V["modem"]:
        mcfg["ra_phase"] = rng.uniform(0, mcfg["ra_period"])
    g = os.path.join(work, "golden")
    lab = Lab(labid, work)
    res = {"variant": variant, "arm": arm, "idx": idx, "modem_cfg": {k: v for k, v in mcfg.items() if k not in ("log", "ctl", "ready", "seed")}}
    try:
        lab.build()
        L = lease_fixture(work)
        # modem state: A holds the lease (seeded from the golden run)
        seed = work + "/golden/modem-state.json"
        start_modem(lab, mcfg, seed)
        dhcpcd_conf(lab)
        # A = owner
        lab.lan_side("a", gua=True, up=True)
        lab.wan_steady("a", L)
        lab.forwarding("a", True)
        # B = standby, WAN down, identity pre-installed (design 2.2.A/B)
        own = arm.endswith("ownmac")
        if own:
            lab.ipb("b", ["link set wan0 address %s" % OWN_MAC])
        lab.lan_side("b", gua=arm.startswith("adopt"), up=False)
        if arm.startswith("adopt"):
            # standby preparation the adopt path needs (E2 finding F3): the kernel delays a new link-local address by up to
            # rtr_solicit_delay (1 s) even with dad_transmits=0 unless accept_dad=0; addresses vanish on link down unless kept
            lab.x("b", "sysctl -qw net.ipv6.conf.wan0.accept_ra=2 net.ipv6.conf.wan0.accept_dad=0 "
                       "net.ipv6.conf.wan0.dad_transmits=0 net.ipv6.conf.wan0.keep_addr_on_down=1")
        dbb = lab.db("b")
        os.makedirs(dbb, exist_ok=True)
        if arm != "current-cold":
            for f in os.listdir(g + "/db"):
                shutil.copy2(g + "/db/" + f, dbb + "/" + f)
        else:
            shutil.copy2(g + "/db/duid", dbb + "/duid")
        # helpers
        if keep_logs or idx < 2:
            lab.spawn("isp", ["tcpdump", "-i", "br0", "-n", "-U", "-w", lab.w + "/br0.pcap"], "tcpdump.out")
            lab.spawn("sw", ["tcpdump", "-i", "lbr", "-n", "-U", "-w", lab.w + "/lbr.pcap", "not", "udp", "port", "7777"], "tcpdump2.out")
            time.sleep(0.5)
        helpers = [lab.spawn("isp", ["python3", HERE + "/tools.py", "echo", lab.w + "/echo.json"], "echo.out"),
                   lab.spawn("b", ["python3", HERE + "/tools.py", "sniff", lab.w + "/sniff.json", "wan0"], "sniff.out"),
                   lab.spawn("c", ["python3", HERE + "/tools.py", "probe", lab.w + "/probe.json", INET4, INET6], "probe.out")]
        ctl = lab.w + "/member.ctl"
        os.mkfifo(ctl)
        mem = lab.spawn_private("b", ["python3", HERE + "/member.py", arm, ctl, lab.w + "/member.json", lab.w], "b", "member.out")
        if not wait_for(lab.w + "/member-ready", 15):
            raise RuntimeError("member not ready: " + open(lab.w + "/member.out").read()[-500:])
        # steady state first: both families must work through A
        t_end = time.time() + 15
        while time.time() < t_end:
            st = read_json(lab.w + "/probe.json.status", {})
            now = time.time()
            if all(st.get(f, {}).get("last_reply") and now - st[f]["last_reply"] < 0.3 for f in "46"):
                break
            time.sleep(0.2)
        else:
            raise RuntimeError("INFRA: no steady state through A")
        time.sleep(1.5)
        # ---- the switch
        modemctl(lab, "flip")
        t_a_down = time.time()
        lab.ipb("a", ["link set wan0 down", "link set lan0 down"])
        lab.forwarding("a", False)
        fd = os.open(ctl, os.O_WRONLY)
        os.write(fd, b"go")
        os.close(fd)
        cap = CAP.get(arm, DEFAULT_CAP)
        t_go = time.time()
        while time.time() - t_go < cap:
            time.sleep(0.25)
            st = read_json(lab.w + "/probe.json.status", {})
            now = time.time()
            if now - t_go < SETTLE:
                continue
            try:
                recent = all(now - st[f]["last_reply"] < 0.5 for f in "46")
                lastloss = max([st[f]["last_loss"] or 0 for f in "46"] + [t_go])
            except (KeyError, TypeError):
                continue
            if recent and now - lastloss >= SETTLE:
                break
        res["ended_by"] = "settled" if time.time() - t_go < cap else "cap"
        open(ctl + ".end", "w").write("1")
        for p in helpers:
            try:
                os.killpg(p.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        for p in helpers:  # wait until the helpers have finished writing their files
            try:
                p.wait(timeout=10)
            except Exception:
                pass
        for _ in range(100):
            if os.path.exists(lab.w + "/member.json"):
                break
            time.sleep(0.1)
        time.sleep(0.2)
        member = read_json(lab.w + "/member.json", {})
        res.update(metrics(read_json(lab.w + "/probe.json", {}), read_json(lab.w + "/echo.json", []),
                           read_json(lab.w + "/sniff.json", []), member, t_a_down))
        res["events"] = [{"dt": round(e["t"] - member.get("t0", e["t"]), 3), **{k: v for k, v in e.items() if k not in ("t",)}}
                         for e in member.get("events", [])]
        if outdir and (keep_logs or idx < 2 or res.get("T_rt4") is None or res.get("T_rt6") is None):
            d = os.path.join(outdir, "logs-%s-%s-%03d" % (variant, arm, idx))
            os.makedirs(d, exist_ok=True)
            for f in ("modem.log", "dhcpcd-cur.log", "dhcpcd-fb.log", "member.out", "modem.out", "sniff.out", "echo.out", "probe.out", "br0.pcap", "lbr.pcap", "sniff.json", "echo.json", "probe.json", "member.json"):
                if os.path.exists(lab.w + "/" + f):
                    shutil.copy(lab.w + "/" + f, d)
    except Exception as e:  # an infrastructure failure is recorded, never dropped silently
        res["error"] = str(e)[:800]
    finally:
        lab.destroy()
        shutil.rmtree(lab.w, ignore_errors=True)
    return res


def metrics(probe, echo, sniff, member, t_a_down):
    t0 = member.get("t0")
    out = {"t0_rel_a_down": None if t0 is None else round(t0 - t_a_down, 4)}
    if t0 is None:
        out["error"] = "no t0"
        return out
    sent, got = probe.get("sent", []), probe.get("got", [])
    rep = {(f, q): t for f, q, t in got}
    for fam in (4, 6):
        after = [(q, ts) for f, q, ts in sent if f == fam and ts >= t0]
        ok = [(q, ts, rep[(fam, q)]) for q, ts in after if (fam, q) in rep and rep[(fam, q)] - ts <= 0.5]
        lost = [q for q, ts in after if not ((fam, q) in rep and rep[(fam, q)] - ts <= 0.5)]
        # leave out the very last second (probes still in flight when the run ended)
        horizon = max([ts for q, ts in after] or [0]) - 1.0
        lost = [q for q in lost if dict(after)[q] < horizon]
        out["T_rt%d" % fam] = round(min(t for q, ts, t in ok) - t0, 3) if ok else None
        if lost:
            lastlost = max(lost)
            later = [t for q, ts, t in ok if q > lastlost]
            out["T_stable%d" % fam] = round(min(later) - t0, 3) if later else None
        else:
            out["T_stable%d" % fam] = out["T_rt%d" % fam]
        out["lost%d" % fam] = len(lost)
        eg = [e for e in sniff if e[0] == fam and e[1] >= t0]
        good = [e for e in eg if (e[2].startswith("198.51.100.") if fam == 4 else e[2].startswith("2001:db8:100:"))]
        out["T_fwd%d" % fam] = round(good[0][1] - t0, 3) if good else None
        out["unnat%d" % fam] = len([e for e in eg if (e[2].startswith("10.") if fam == 4 else e[2].startswith("fd"))])
        de = [e for e in echo if e[0] == fam and e[2] >= t0 and e[3] != ""]
        out["T_del%d" % fam] = round(de[0][2] - t0, 3) if de else None
    return out


# ---------------------------------------------------------------- matrix
def pct(xs, p):
    xs = sorted(xs)
    if not xs:
        return None
    k = (len(xs) - 1) * p / 100.0
    f = int(k)
    c = min(f + 1, len(xs) - 1)
    return round(xs[f] + (xs[c] - xs[f]) * (k - f), 3)


def summarize(results):
    S = {}
    for r in results:
        S.setdefault(r["variant"], {}).setdefault(r["arm"], []).append(r)
    out = {}
    for v, arms in S.items():
        out[v] = {}
        for a, rs in arms.items():
            e = {"n": len(rs), "errors": len([r for r in rs if r.get("error")]), "ended_by_cap": len([r for r in rs if r.get("ended_by") == "cap"])}
            for k in ("T_fwd4", "T_del4", "T_rt4", "T_stable4", "T_fwd6", "T_del6", "T_rt6", "T_stable6"):
                xs = [r[k] for r in rs if r.get(k) is not None]
                e[k] = {"n_ok": len(xs), "n_none": len(rs) - len(xs), "min": min(xs) if xs else None,
                        "median": pct(xs, 50), "p95": pct(xs, 95), "max": max(xs) if xs else None}
            e["unnat_runs"] = len([r for r in rs if (r.get("unnat4") or 0) > 0 or (r.get("unnat6") or 0) > 0])
            out[v][a] = e
    return out


def load_all(outdir):
    rs = []
    for root, _, files in os.walk(outdir + "/evidence"):
        for f in files:
            if f.startswith("run-") and f.endswith(".json"):
                rs.append(json.load(open(os.path.join(root, f))))
    return rs


def matrix(work, outdir, runs, workers, only=None, quick=False, shard=None, arms_only=None):
    os.makedirs(outdir + "/evidence", exist_ok=True)
    golden(work)
    jobs = []
    for v, V in VARIANTS.items():
        if only and v not in only:
            continue
        for a in V["arms"]:
            if arms_only and a not in arms_only:
                continue
            n = runs
            for i in range(n):
                jobs.append((v, a, i))
    jobs.sort()
    if shard:
        jobs = [j for k, j in enumerate(jobs) if k % shard[1] == shard[0]]
    # resume: a finished run is never repeated
    jobs = [j for j in jobs if not os.path.exists("%s/evidence/%s/%s/run-%03d.json" % (outdir, j[0], j[1], j[2]))]
    random.Random(7).shuffle(jobs)  # interleave so host-load drift hits all arms alike
    results = []
    free = list(range(1, workers + 1))
    import threading
    lock = threading.Lock()

    def work_item(j):
        with lock:
            lid = free.pop()
        try:
            r = run_one(work, lid, j[0], j[1], j[2], outdir + "/evidence")
        finally:
            with lock:
                free.append(lid)
        d = "%s/evidence/%s/%s" % (outdir, j[0], j[1])
        os.makedirs(d, exist_ok=True)
        json.dump(r, open("%s/run-%03d.json" % (d, j[2]), "w"), indent=1)
        with lock:
            results.append(r)
            if len(results) % 10 == 0:
                print("done %d/%d" % (len(results), len(jobs)), flush=True)
        return r

    with ThreadPoolExecutor(workers) as ex:
        list(ex.map(work_item, jobs))
    json.dump(summarize(load_all(outdir)), open(outdir + "/summary.json", "w"), indent=1)
    return results


if __name__ == "__main__":
    cmd = sys.argv[1]
    work = sys.argv[2]
    if cmd == "golden":
        golden(work)
    elif cmd == "one":
        r = run_one(work, 9, sys.argv[3], sys.argv[4], int(sys.argv[5]) if len(sys.argv) > 5 else 0, "/tmp/e2one", True)
        print(json.dumps(r, indent=1))
    elif cmd == "matrix":
        w = 3
        only = None
        if "--workers" in sys.argv:
            w = int(sys.argv[sys.argv.index("--workers") + 1])
        if "--variants" in sys.argv:
            only = sys.argv[sys.argv.index("--variants") + 1].split(",")
        shard = None
        if "--shard" in sys.argv:
            i, n = sys.argv[sys.argv.index("--shard") + 1].split("/")
            shard = (int(i), int(n))
        arms_only = sys.argv[sys.argv.index("--arms") + 1].split(",") if "--arms" in sys.argv else None
        matrix(work, sys.argv[3], int(sys.argv[4]), w, only, shard=shard, arms_only=arms_only)
