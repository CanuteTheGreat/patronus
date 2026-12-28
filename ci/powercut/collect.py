#!/usr/bin/env python3
"""collect.py OUT_DIR [--json FILE]: the numbers of a hand campaign from the cut-NN.json / scenario-*.json files under OUT_DIR/COMBO/.
A cut counts once (the file that is the accepted result of its number); `did_not_recover` is the sum of the cuts after which the machine, left alone,
did not boot, route, log in, keep its configuration, sit on X or Y complete, and take the next update.
Run with `python3 -I` (the files come from a VM)."""
import glob, json, os, sys

COMBOS = ["openrc-zfs", "systemd-zfs", "openrc-xfs", "systemd-xfs"]


def load(p):
    try:
        return json.load(open(p))
    except Exception:
        return None


def combo(out, c):
    cuts = {}                        # (kind, number) -> result; later directories (reruns) replace earlier ones
    for sub, kind in (("campaign", "pre"), ("campaign-world", "world"), ("campaign-world-rerun", "world")):
        for p in sorted(glob.glob(f"{out}/{c}/{sub}/cut-*.json")):
            d = load(p)
            if d is None:
                continue
            cuts[(kind, d["n"])] = d
    res = [d for _, d in sorted(cuts.items())]
    segs, modes = {}, {}
    for d in res:
        segs[d["segment"]] = segs.get(d["segment"], 0) + 1
        m = d.get("cut", {}).get("mode")
        modes[m] = modes.get(m, 0) + 1
    sc = {}
    for p in sorted(glob.glob(f"{out}/{c}/scenarios/scenario-*.json")):
        d = load(p)
        if d:
            sc[d["scenario"]] = bool(d.get("returned_to_old_version"))
    return dict(
        cuts=len(res),
        did_not_recover=sum(1 for d in res if d.get("did_not_recover")),
        booted_by_itself=sum(1 for d in res if d.get("boots_by_itself")),
        healthy_at_boot=sum(1 for d in res if d.get("at_boot", {}).get("ok")),
        extra_unplanned_restarts=sum(d.get("extra_cuts", 0) for d in res),
        final_x=sum(1 for d in res if d.get("final_version_after_recovery", "").endswith("100")),
        final_y=sum(1 for d in res if d.get("final_version_after_recovery", "").endswith("200")),
        segments=dict(sorted(segs.items())), cut_modes=dict(sorted(modes.items(), key=lambda x: str(x[0]))),
        bad_versions=sc,
    )


def main():
    out = sys.argv[1]
    r = {c.replace("-", "_"): combo(out, c) for c in COMBOS if os.path.isdir(f"{out}/{c}")}
    if "--json" in sys.argv:
        json.dump(r, open(sys.argv[sys.argv.index("--json") + 1], "w"), indent=1)
    for c, v in r.items():
        print(c, v["cuts"], "cuts,", v["did_not_recover"], "did not recover;", v["bad_versions"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
