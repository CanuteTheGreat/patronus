#!/usr/bin/env python3
"""Row 10 experiment: why do flows leave the new owner's WAN un-NATed after a conntrack replay?

Same topology as e2lab (shared WAN identity adopted statically), plus a sync link with real conntrackd (FTFW) between the
members. Each scenario is one ordering of the takeover steps on member B; flows (UDP, ICMP, long TCP) run through A first.
  unnat.py matrix WORK OUT RUNS [--workers N] [--scenarios a,b]
"""
import json
import os
import random
import shutil
import signal
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lab import Lab, run, INET4  # noqa: E402
import e2lab  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
NATRULE = 'table ip nat {\n chain post {\n  type nat hook postrouting priority 100;\n  oifname "wan0" masquerade\n }\n}\n'
FW = """table inet fw {
 chain input { type filter hook input priority 0; policy drop;
  iifname "lo" accept
  ct state established,related accept
  ct state invalid drop
  iifname { "lan0", "sync0" } accept
  iifname "wan0" udp dport 546 accept
  iifname "wan0" icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept
 }
 chain forward { type filter hook forward priority 0; policy drop;
  ct state established,related accept
  ct state invalid drop
  iifname "lan0" oifname "wan0" accept
 }
}
"""
FWONLY = FW
NATEMPTY = 'table ip nat {\n chain post {\n  type nat hook postrouting priority 100;\n }\n}\n'
GUARD = ('table inet wanguard {\n chain out {\n  type filter hook postrouting priority 300; policy accept;\n'
         '  oifname "wan0" ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } counter drop\n }\n}\n')


def ctd_conf(lab, who, me, peer):
    p = lab.w + "/ct-%s" % who
    open(p + ".conf", "w").write("""Sync {
    Mode FTFW { }
    UDP {
        IPv4_address 192.168.77.%d
        IPv4_Destination_Address 192.168.77.%d
        Port 3780
        Interface sync0
        SndSocketBuffer 1249280
        RcvSocketBuffer 1249280
        Checksum on
    }
}
General {
    HashSize 8192
    HashLimit 65535
    LogFile off
    Syslog off
    LockFile %s.lock
    UNIX {
        Path %s.ctl
        Backlog 20
    }
    NetlinkBufferSize 262142
    NetlinkBufferSizeMaxGrowth 655355
    Filter From Userspace {
        Protocol Accept {
            TCP
            UDP
            ICMP
        }
        Address Ignore {
            IPv4_address 127.0.0.1
            IPv4_address 192.168.77.0/24
            IPv4_address 198.51.100.1
        }
    }
}
""" % (me, peer, p, p))
    return p + ".conf"


def ctd(lab, who, *args):
    return lab.x(who, "conntrackd -C %s/ct-%s.conf %s" % (lab.w, who, " ".join(args)), check=False)


def b_do(lab, step, who="b"):
    """one takeover primitive on a member"""
    if step == "wan":
        lab.ipb(who, ["link set wan0 up", "addr replace 198.51.100.10/24 dev wan0", "route replace default via 198.51.100.1 dev wan0"])
    elif step == "lan":
        lab.ipb(who, ["link set lan0 up"])
    elif step == "fwd":
        lab.x(who, "sysctl -qw net.ipv4.ip_forward=1")
    elif step == "rules":  # the full ruleset in ONE atomic load (filter + NAT), as the firewall applier does
        lab.x(who, "nft -f %s/rules.nft" % lab.w)
    elif step == "fw":
        lab.x(who, "nft -f %s/fw.nft" % lab.w)
    elif step == "nat":
        lab.x(who, "nft -f %s/nat.nft" % lab.w)
    elif step == "natempty":
        lab.x(who, "nft -f %s/natempty.nft" % lab.w)
    elif step == "natrule":
        lab.x(who, "nft add rule ip nat post oifname wan0 masquerade")
    elif step == "commit":
        for a in ("-c", "-f", "-R", "-B"):  # the product's order: ha-notify.sh MASTER
            ctd(lab, who, a)
    elif step == "guard":
        lab.x(who, "nft -f %s/guard.nft" % lab.w)
    elif step == "sweep":  # drop every tracked flow once the rules are in; NAT is decided again by the next packet
        lab.x(who, "conntrack -F", check=False)
    else:
        raise ValueError(step)


# scenario = (tables already loaded on the standby B, ordered takeover steps; "~" = random pause 20..300 ms)
SCEN = {
    "design-order":        (("fw", "nat"), ["wan", "commit", "fwd", "lan"]),
    "fwd-before-commit":   (("fw", "nat"), ["wan", "fwd", "lan", "~", "commit"]),
    "failback":            (("fw", "nat"), ["wan", "commit", "fwd", "lan"]),
    "wan-late":            (("fw", "nat"), ["fwd", "lan", "~", "wan", "commit"]),
    "no-ruleset-yet":      ((), ["wan", "fwd", "lan", "~", "rules", "~", "commit"]),
    "no-ruleset-nosync":   ((), ["wan", "fwd", "lan", "~", "rules"]),
    "fw-before-nat":       (("fw",), ["wan", "fwd", "lan", "~", "nat", "~", "commit"]),
    "empty-nat-chain":     (("fw", "natempty"), ["wan", "fwd", "lan", "~", "natrule", "~", "commit"]),
    "commit-before-nat":   (("fw",), ["wan", "commit", "~", "nat", "~", "fwd", "lan"]),
    "fw-before-nat+sweep": (("fw",), ["wan", "fwd", "lan", "~", "nat", "~", "commit", "sweep"]),
    "fw-before-nat+guard": (("fw",), ["guard", "wan", "fwd", "lan", "~", "nat", "~", "commit"]),
}
NOSYNC = {"no-ruleset-nosync"}


def flip_to_b(lab, steps, rng, _unused=None):
    for st in steps:
        if st == "~":
            time.sleep(rng.uniform(0.02, 0.3))
        else:
            b_do(lab, st)


def run_one(work, labid, name, idx, outdir):
    init, steps = SCEN[name]
    rng = random.Random("%s/%d" % (name, idx))
    lab = Lab(labid, work)
    res = {"scenario": name, "idx": idx}
    keep = idx < 2
    try:
        lab.build()
        lab.ipb("a", ["link add sync0 type veth peer name sync0 netns %s" % lab.ns["b"]])
        lab.ipb("a", ["link set sync0 up", "addr add 192.168.77.1/24 dev sync0"])
        lab.ipb("b", ["link set sync0 up", "addr add 192.168.77.2/24 dev sync0"])
        L = e2lab.lease_fixture(work)
        e2lab.start_modem(lab, {"v4_delay": 0, "v6_delay": 0, "ra_period": 3, "rs_reply": 0.1}, work + "/golden/modem-state.json")
        open(lab.w + "/nat.nft", "w").write(NATRULE)
        open(lab.w + "/rules.nft", "w").write(FW + NATRULE)
        open(lab.w + "/fw.nft", "w").write(FW)
        open(lab.w + "/natempty.nft", "w").write(NATEMPTY)
        open(lab.w + "/guard.nft", "w").write(GUARD)
        for who in ("a", "b"):  # Lab.build() preloads a NAT table; this experiment controls rule loading itself
            lab.x(who, "nft delete table ip nat")
        lab.lan_side("a", gua=False, up=True)
        lab.wan_steady("a", L)
        lab.x("a", "nft -f %s/rules.nft" % lab.w)
        lab.forwarding("a", True)
        lab.lan_side("b", gua=False, up=False)
        # standby B: addresses of the shared identity pre-installed on the (down) interfaces; no forwarding
        lab.x("b", "sysctl -qw net.ipv6.conf.wan0.accept_dad=0 net.ipv6.conf.wan0.keep_addr_on_down=1")
        for t in init:
            b_do(lab, t, "b")
        if name not in NOSYNC:
            for who, me, peer in (("a", 1, 2), ("b", 2, 1)):
                ctd_conf(lab, who, me, peer)
                lab.spawn(who, ["conntrackd", "-C", "%s/ct-%s.conf" % (lab.w, who)], "ct-%s.out" % who)
            time.sleep(1.0)
        helpers = [lab.spawn("isp", ["python3", HERE + "/tools.py", "echo", lab.w + "/echo.json"], "echo.out"),
                   lab.spawn("isp", ["python3", HERE + "/tools.py", "tcpecho", lab.w + "/x", "203.0.113.7"], "tcpecho.out"),
                   lab.spawn("b", ["python3", HERE + "/tools.py", "sniff4", lab.w + "/sniff.json", "wan0"], "sniff.out"),
                   lab.spawn("a", ["python3", HERE + "/tools.py", "sniff4", lab.w + "/sniffa.json", "wan0"], "sniffa.out")]
        time.sleep(0.3)
        helpers += [lab.spawn("c", ["python3", HERE + "/tools.py", "probe", lab.w + "/probe.json", INET4, "-"], "probe.out"),
                    lab.spawn("c", ["python3", HERE + "/tools.py", "tcpprobe", lab.w + "/tcp.json", INET4], "tcpprobe.out"),
                    lab.spawn("c", ["python3", HERE + "/tools.py", "icmpprobe", lab.w + "/icmp.json", INET4], "icmpprobe.out")]
        if keep:
            helpers.append(lab.spawn("b", ["conntrack", "-E", "-o", "timestamp,extended"], "ct-events-b.log"))
            helpers.append(lab.spawn("isp", ["tcpdump", "-i", "br0", "-n", "-U", "-w", lab.w + "/isp-tcp.pcap", "tcp", "port", "7778"], "tcpdump-isp.out"))
        time.sleep(4.0)
        if name not in NOSYNC:
            cache = ctd(lab, "b", "-e").stdout
            res["ext_cache_before"] = len([l for l in cache.splitlines() if "src=" in l])
        # ---- the switch
        lab.forwarding("a", False)
        lab.ipb("a", ["link set wan0 down", "link set lan0 down"])
        e2lab.modemctl(lab, "flip")
        t0 = time.time()
        res["t0"] = t0
        flip_to_b(lab, steps, rng)
        res["steps_done_dt"] = round(time.time() - t0, 3)
        time.sleep(14.0)
        if name == "failback":
            # B owns the flows now: hand them back to A with the same ordered steps (A's own stale entries are still in its table)
            lab.forwarding("b", False)
            lab.ipb("b", ["link set wan0 down", "link set lan0 down"])
            t1 = time.time()
            res["t1"] = t1
            e2lab.modemctl(lab, "flip")
            for st in steps:
                if st == "~":
                    time.sleep(rng.uniform(0.02, 0.3))
                else:
                    b_do(lab, st, "a")
            time.sleep(14.0)
        if keep:
            who = "a" if name == "failback" else "b"
            res["conntrack_dump"] = lab.x(who, "conntrack -L -o extended", check=False).stdout[-3000:]
            res["nft_b"] = lab.x("b", "nft list ruleset", check=False).stdout[-1500:]
            res["ctd_stats_b"] = ctd(lab, "b", "-s").stdout[-1200:] if name not in NOSYNC else ""
        res["t_end"] = time.time()
        for p in helpers:
            try:
                os.killpg(p.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        for p in helpers:
            try:
                p.wait(timeout=8)
            except Exception:
                pass
        res.update(analyse(lab, res.get("t1") or t0, name, res["t_end"], "sniffa.json" if name == "failback" else "sniff.json"))
        if keep:
            d = os.path.join(outdir, "logs-%s-%03d" % (name, idx))
            os.makedirs(d, exist_ok=True)
            for f in ("ct-events-b.log", "ct-a.out", "ct-b.out", "icmpprobe.out", "modem.log", "tcpprobe.out", "tcpecho.out",
                      "probe.out", "echo.out", "sniff.out", "sniff.json", "sniffa.json", "isp-tcp.pcap"):
                if os.path.exists(lab.w + "/" + f):
                    shutil.copy(lab.w + "/" + f, d)
    except Exception as e:
        res["error"] = str(e)[:600]
    finally:
        lab.destroy()
        shutil.rmtree(lab.w, ignore_errors=True)
    return res


def analyse(lab, t0, name, t_end, sniff_file):
    out = {}
    sn = json.load(open(lab.w + "/" + sniff_file)) if os.path.exists(lab.w + "/" + sniff_file) else []
    # the sniffer sits on B's WAN: after the failback it only shows what B (no longer owner) sent
    kinds = {1: "icmp", 6: "tcp", 17: "udp"}
    for proto, kind in kinds.items():
        pk = [e for e in sn if e[0] == proto and e[1] >= (lab_t(lab, "t0") if False else 0)]
        bad = [e for e in pk if e[2].startswith("10.") and e[1] >= t0]
        good = [e for e in pk if e[2].startswith("198.51.100.") and e[1] >= t0]
        out["unnat_%s" % kind] = len(bad)
        out["nat_%s" % kind] = len(good)
        out["unnat_%s_span" % kind] = round(bad[-1][1] - bad[0][1], 2) if bad else 0
        out["unnat_%s_first_dt" % kind] = round(bad[0][1] - t0, 3) if bad else None
    pr = json.load(open(lab.w + "/probe.json")) if os.path.exists(lab.w + "/probe.json") else {"sent": [], "got": []}
    out.update(flow_stats(pr["sent"], [(f, q, t) for f, q, t in pr["got"]], t0, "udp", True))
    tc = json.load(open(lab.w + "/tcp.json")) if os.path.exists(lab.w + "/tcp.json") else {"sent": [], "got": []}
    out.update(flow_stats([(4, q, t) for q, t in tc["sent"]], [(4, q, t) for q, t in tc["got"]], t0, "tcp", True))
    ic = json.load(open(lab.w + "/icmp.json")) if os.path.exists(lab.w + "/icmp.json") else {"sent": [], "got": []}
    out.update(flow_stats([(4, q, t) for q, t in ic["sent"]], [(4, q & 0xFFFF, t) for q, t in ic["got"]], t0, "icmp", True))
    return out


def lab_t(lab, k):
    return 0


def flow_stats(sent, got, t0, tag, _):
    rep = {(f, q): t for f, q, t in got}
    after = [(f, q, ts) for f, q, ts in sent if ts >= t0]
    ok = [(q, ts, rep[(f, q)]) for f, q, ts in after if (f, q) in rep and rep[(f, q)] - ts < 2.0]
    horizon = max([ts for f, q, ts in after] or [0]) - 2.0
    lost = [q for f, q, ts in after if ts < horizon and not ((f, q) in rep and rep[(f, q)] - ts < 2.0)]
    # TCP delivers late rather than never: judge recovery by 'were the last 3 s answered'
    tail = [(q, ts) for f, q, ts in after if ts > (after[-1][2] - 3.0)] if after else []
    tail_ok = len([1 for q, ts in tail if (4, q) in rep])
    return {"%s_first_reply_dt" % tag: round(min(t for q, ts, t in ok) - t0, 3) if ok else None,
            "%s_lost" % tag: len(lost), "%s_recovered" % tag: bool(tail) and tail_ok >= 0.9 * len(tail),
            "%s_outage_s" % tag: round(((max(q for q in lost) - min(q for q in lost) + 1) / 50.0), 2) if lost else 0}


def icmp_stats(got, t0, t_end):
    if not got:
        return {"icmp_recovered": False, "icmp_outage_s": None}
    seqs = sorted(q for f, q, t in got if t >= t0 - 0.5)
    ts = sorted(t for f, q, t in got)
    last = ts[-1]
    gaps = [b - a for a, b in zip(ts, ts[1:]) if a >= t0 - 0.2]
    return {"icmp_recovered": last >= t_end - 1.0, "icmp_outage_s": round(max(gaps), 2) if gaps else 0}


def summarize(rs):
    S = {}
    for r in rs:
        S.setdefault(r["scenario"], []).append(r)
    out = {}
    for n, xs in S.items():
        e = {"n": len(xs), "errors": len([r for r in xs if r.get("error")])}
        for k in ("icmp", "tcp", "udp"):
            e["runs_with_unnat_%s" % k] = len([r for r in xs if (r.get("unnat_%s" % k) or 0) > 0])
            e["unnat_%s_pkts_median" % k] = sorted([r.get("unnat_%s" % k) or 0 for r in xs])[len(xs) // 2]
            e["unnat_%s_span_max" % k] = max([r.get("unnat_%s_span" % k) or 0 for r in xs])
            e["%s_not_recovered" % k] = len([r for r in xs if r.get("%s_recovered" % k) is False])
        out[n] = e
    return out


def matrix(work, outdir, runs, workers, only=None, shard=None):
    os.makedirs(outdir + "/evidence", exist_ok=True)
    if not os.path.exists(work + "/golden/modem-state.json"):
        e2lab.golden(work)
    jobs = sorted((n, i) for n in SCEN if (not only or n in only) for i in range(runs))
    if shard:
        jobs = [j for k, j in enumerate(jobs) if k % shard[1] == shard[0]]
    jobs = [j for j in jobs if not os.path.exists("%s/evidence/%s/run-%03d.json" % (outdir, j[0], j[1]))]  # resume
    random.Random(11).shuffle(jobs)
    free = list(range(1, workers + 1))
    import threading
    lock = threading.Lock()
    results = []

    def one(j):
        with lock:
            lid = free.pop()
        try:
            r = run_one(work, 20 + lid, j[0], j[1], outdir + "/evidence")
        finally:
            with lock:
                free.append(lid)
        d = "%s/evidence/%s" % (outdir, j[0])
        os.makedirs(d, exist_ok=True)
        json.dump(r, open("%s/run-%03d.json" % (d, j[1]), "w"), indent=1)
        with lock:
            results.append(r)
            if len(results) % 10 == 0:
                print("done %d/%d" % (len(results), len(jobs)), flush=True)

    with ThreadPoolExecutor(workers) as ex:
        list(ex.map(one, jobs))
    json.dump(summarize(e2lab.load_all(outdir) if False else results), open(outdir + "/summary.json", "w"), indent=1)


if __name__ == "__main__":
    work = sys.argv[2]
    if sys.argv[1] == "one":
        print(json.dumps(run_one(work, 29, sys.argv[3], int(sys.argv[4]) if len(sys.argv) > 4 else 0, "/tmp/unone"), indent=1))
    elif sys.argv[1] == "matrix":
        w = int(sys.argv[sys.argv.index("--workers") + 1]) if "--workers" in sys.argv else 2
        only = sys.argv[sys.argv.index("--scenarios") + 1].split(",") if "--scenarios" in sys.argv else None
        shard = None
        if "--shard" in sys.argv:
            i, n = sys.argv[sys.argv.index("--shard") + 1].split("/")
            shard = (int(i), int(n))
        matrix(work, sys.argv[3], int(sys.argv[4]), w, only, shard)
