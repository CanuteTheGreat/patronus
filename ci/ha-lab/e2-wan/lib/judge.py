#!/usr/bin/env python3
"""Apply criteria.json to the two experiment outputs and write verdict.json + tables.md.
  judge.py CRITERIA WAN_OUT UNNAT_OUT OUTDIR"""
import json
import os
import sys

crit = json.load(open(sys.argv[1]))
wan_dir, un_dir, out = sys.argv[2], sys.argv[3], sys.argv[4]


def runs_of(d):
    rs = []
    for root, _, files in os.walk(d + "/evidence"):
        for f in files:
            if f.startswith("run-") and f.endswith(".json"):
                rs.append(json.load(open(os.path.join(root, f))))
    return rs


def pct(xs, p):
    xs = sorted(xs)
    if not xs:
        return None
    k = (len(xs) - 1) * p / 100.0
    f = int(k)
    c = min(f + 1, len(xs) - 1)
    return xs[f] + (xs[c] - xs[f]) * (k - f)


wan = runs_of(wan_dir)
un = runs_of(un_dir)
res = {"criteria": {}, "wan_runs": len(wan), "unnat_runs": len(un)}
errs = [r for r in wan + un if r.get("error")]
res["infra_errors"] = len(errs)
ok_runs = [r for r in wan if not r.get("error")]


def stat(variant, arm, key):
    xs = [r.get(key) for r in ok_runs if r["variant"] == variant and r["arm"] == arm]
    n = len(xs)
    got = [x for x in xs if x is not None]
    return {"n": n, "none": n - len(got), "median": pct(got, 50), "p95": pct(got, 95), "max": max(got) if got else None, "min": min(got) if got else None}


tables = []
variants = sorted({r["variant"] for r in wan})
arms_of = {v: sorted({r["arm"] for r in wan if r["variant"] == v}) for v in variants}

# --- C1 faster in the baseline
c1 = crit["faster_baseline"]
v = c1["variant"]
rows, c1ok = [], True
for m in c1["metrics"]:
    a, c = stat(v, "adopt", m), stat(v, "current", m)
    ratio = (a["median"] / c["median"]) if a["median"] is not None and c["median"] else None
    good = ratio is not None and ratio <= c1["max_ratio_median_adopt_over_current"] and a["none"] == 0
    c1ok &= good
    rows.append({"metric": m, "adopt_median": a["median"], "current_median": c["median"], "ratio": ratio, "adopt_never": a["none"], "ok": good})
res["criteria"]["faster_baseline"] = {"ok": c1ok, "rows": rows}

# --- C2 worst case equals today (every variant that has both arms; the own-MAC negative control is not an arm of the design)
c2 = crit["worst_case_equals_today"]
rows, c2ok = [], True
for v in variants:
    if "adopt" not in arms_of[v] or "current" not in arms_of[v]:
        continue
    for m in c2["metrics"]:
        a, c = stat(v, "adopt", m), stat(v, "current", m)
        if a["none"] or a["median"] is None:
            good = False
        else:
            good = a["median"] <= (c["median"] or 0) + c2["max_median_excess_s"] and (a["p95"] or 0) <= (c["p95"] or 0) + c2["max_p95_excess_s"]
        c2ok &= good
        rows.append({"variant": v, "metric": m, "adopt_median": a["median"], "adopt_p95": a["p95"], "adopt_never": a["none"],
                     "current_median": c["median"], "current_p95": c["p95"], "ok": good})
res["criteria"]["worst_case_equals_today"] = {"ok": c2ok, "rows": rows}

# --- post-hoc follow-up (NOT part of the verdict): adopt-v2 against the same tolerances
ph = crit.get("posthoc_v2")
res["posthoc_v2"] = None
if ph and any("adopt-v2" in arms_of[v] for v in variants):
    rows, okall = [], True
    for v in ph["variants"]:
        if "adopt-v2" not in arms_of.get(v, []):
            continue
        for m in c2["metrics"]:
            a2, c = stat(v, "adopt-v2", m), stat(v, "current", m)
            good = a2["none"] == 0 and a2["median"] is not None and a2["median"] <= (c["median"] or 0) + c2["max_median_excess_s"] and (a2["p95"] or 0) <= (c["p95"] or 0) + c2["max_p95_excess_s"]
            okall &= good
            rows.append({"variant": v, "metric": m, "v2_median": a2["median"], "v2_p95": a2["p95"], "v2_never": a2["none"], "n": a2["n"],
                         "current_median": c["median"], "current_p95": c["p95"], "ok": good})
    b2 = stat("slow-ok", "adopt-v2", "T_stable4")
    res["posthoc_v2"] = {"ok": okall, "rows": rows, "slow_ok_v4_median": b2["median"], "note": "post-hoc follow-up written after the verdict; not part of it"}

# --- shared MAC
sm = crit["shared_mac_needed"]
a = stat("mac-lock", "adopt", "T_stable4")
o = [r for r in ok_runs if r["variant"] == "mac-lock" and r["arm"] == "adopt-ownmac"]
fail_frac = (len([r for r in o if r.get("T_rt4") is None and r.get("T_rt6") is None]) / len(o)) if o else None
smok = a["median"] is not None and a["median"] <= sm["adopt_shared_mac_max_median_s"] and fail_frac is not None and fail_frac >= sm["adopt_own_mac_must_fail_runs_fraction"]
res["criteria"]["shared_mac_needed"] = {"ok": smok, "adopt_shared_median_v4": a["median"], "own_mac_never_connected_fraction": fail_frac}

# --- no un-NAT in the WAN matrix
leak = [r for r in ok_runs if (r.get("unnat4") or 0) > 0 or (r.get("unnat6") or 0) > 0]
res["criteria"]["no_unnat_leak_wan_matrix"] = {"ok": len(leak) <= crit["no_unnat_leak"]["max_runs"], "runs_with_leak": len(leak)}

# --- infra errors
tot = len(wan) + len(un)
res["criteria"]["infra_errors"] = {"ok": (len(errs) / tot if tot else 1) <= crit["max_infra_error_fraction"], "errors": len(errs), "total": tot}

# --- min runs per arm
small = {(v, a): len([r for r in wan if r["variant"] == v and r["arm"] == a]) for v in variants for a in arms_of[v]}
quick = bool(os.environ.get("E2_QUICK"))
res["quick"] = quick
res["criteria"]["min_runs"] = {"ok": quick or all(n >= crit["min_runs_per_arm"] for n in small.values()), "smallest": min(small.values()) if small else 0,
                               "note": "E2_QUICK smoke run: run-count criterion skipped, verdict is NOT evidence" if quick else ""}

# --- row 10
U = {}
for r in un:
    if not r.get("error"):
        U.setdefault(r["scenario"], []).append(r)


def anyleak(r):
    return (r.get("unnat_icmp") or 0) + (r.get("unnat_udp") or 0) + (r.get("unnat_tcp") or 0) > 0


def persistent(r):
    return (r.get("unnat_icmp_span") or 0) >= 10 and r.get("icmp_recovered") is False


def recovered(r):
    return r.get("icmp_recovered") is True and r.get("udp_recovered") is True


uc = crit["unnat"]
d = uc["design_order_clean"]
bad = {s: len([r for r in U.get(s, []) if anyleak(r)]) for s in d["scenarios"]}
res["criteria"]["unnat_design_order_clean"] = {"ok": all(U.get(s) for s in d["scenarios"]) and sum(bad.values()) <= d["max_runs_with_unnat_packets"], "runs_with_leak": bad}
cr = uc["cause_reproduced"]
frac = {s: (len([r for r in U.get(s, []) if persistent(r)]) / len(U[s])) if U.get(s) else None for s in cr["scenarios"]}
res["criteria"]["unnat_cause_reproduced"] = {"ok": all(f is not None and f >= cr["min_fraction_persistent"] for f in frac.values()), "fraction_persistent": frac}
tr = uc["transient_only"]
frac = {s: (len([r for r in U.get(s, []) if recovered(r)]) / len(U[s])) if U.get(s) else None for s in tr["scenarios"]}
res["criteria"]["unnat_transient_only"] = {"ok": all(f is not None and f >= tr["min_fraction_recovered"] for f in frac.values()), "fraction_recovered": frac}
pv = uc["prevention"]
g = U.get(pv["guard_scenario"], [])
sw = U.get(pv["sweep_scenario"], [])
gl = len([r for r in g if anyleak(r)])
gr = len([r for r in g if recovered(r)]) / len(g) if g else None
sr = len([r for r in sw if recovered(r)]) / len(sw) if sw else None
res["criteria"]["unnat_prevention"] = {"ok": bool(g and sw) and gl <= pv["guard_max_runs_with_unnat_packets"] and gr >= pv["guard_min_fraction_recovered"] and sr >= pv["sweep_min_fraction_recovered"],
                                       "guard_runs_with_leak": gl, "guard_recovered": gr, "sweep_recovered": sr}

failed = [k for k, v in res["criteria"].items() if not v["ok"]]
res["failed"] = failed
res["verdict"] = "holds" if not failed else "disproved"
os.makedirs(out, exist_ok=True)
json.dump(res, open(out + "/verdict.json", "w"), indent=1)

# ---- tables
L = ["## Takeover time, link up to traffic flowing again (seconds, median / p95 / max over the runs)", "",
     "`stable` = first moment after which every later probe is answered. v4 and v6 are probed separately at 50 packets/s each.", "",
     "| variant | arm | runs | v4 first forwarded | v4 stable | v6 first forwarded | v6 stable | never connected (v4/v6) |", "|---|---|---|---|---|---|---|---|"]


def f(s):
    return "-" if s["median"] is None else "%.2f / %.2f / %.2f" % (s["median"], s["p95"], s["max"])


for v in variants:
    for a in arms_of[v]:
        n = small[(v, a)]
        s4, f4, s6, f6 = stat(v, a, "T_stable4"), stat(v, a, "T_fwd4"), stat(v, a, "T_stable6"), stat(v, a, "T_fwd6")
        L.append("| %s | %s | %d | %s | %s | %s | %s | %d / %d |" % (v, a, n, f(f4), f(s4), f(f6), f(s6), s4["none"], s6["none"]))
L += ["", "## Row 10: un-NATed packets on the new owner's WAN after a conntrack replay", "",
      "| scenario | runs | runs with any un-NATed packet | persistent (>=10 s, flow never healed) | ICMP flow recovered | TCP flow recovered | median un-NATed ICMP packets |", "|---|---|---|---|---|---|---|"]
for s in sorted(U):
    rs = U[s]
    L.append("| %s | %d | %d | %d | %d | %d | %s |" % (s, len(rs), len([r for r in rs if anyleak(r)]), len([r for r in rs if persistent(r)]),
                                                     len([r for r in rs if r.get("icmp_recovered")]), len([r for r in rs if r.get("tcp_recovered")]),
                                                     sorted([r.get("unnat_icmp") or 0 for r in rs])[len(rs) // 2]))
if res["posthoc_v2"]:
    L += ["", "## Post-hoc follow-up (not part of the verdict): one REBIND for address and prefix (`adopt-v2`)", "",
          "| variant | metric | v2 median / p95 | today median / p95 | ok |", "|---|---|---|---|---|"]
    for r in res["posthoc_v2"]["rows"]:
        L.append("| %s | %s | %.2f / %.2f | %.2f / %.2f | %s |" % (r["variant"], r["metric"], r["v2_median"] or -1, r["v2_p95"] or -1, r["current_median"], r["current_p95"], "yes" if r["ok"] else "NO"))
L += ["", "## Criteria", "", "| criterion | result |", "|---|---|"]
for k, v in res["criteria"].items():
    L.append("| %s | %s |" % (k, "PASS" if v["ok"] else "FAIL"))
open(out + "/tables.md", "w").write("\n".join(L) + "\n")
print(json.dumps({"verdict": res["verdict"], "failed": failed, "wan_runs": len(wan), "unnat_runs": len(un), "errors": len(errs)}))
