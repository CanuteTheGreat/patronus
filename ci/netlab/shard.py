#!/usr/bin/env python3
"""Even shards of the netlab work by measured time (ci/netlab/shard-weights.json).

  shard.py N I        print shard I (1..N) as lines: `scn <path>` (run by ci/netlab/run.sh) and
                      `lan <init> <test>` (run by ci/netlab/lan-services.sh)
  shard.py --check N  prove the N shards together are exactly the full unit list, each unit once

The unit list is computed from the files on disk with the same selection the jobs used before sharding
(core = run.sh's default set, features = lane-j/k/n/s/t/y, lan = the five lan-services tests x openrc/systemd),
so a new scenario lands in some shard by itself; every shard computes the same partition (deterministic LPT).
"""
import glob, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))


def feature_lanes():
    """Feature lane letters: one file each in ci/netlab/feature-lanes.d/ (also read by run.sh). A file that is not a single letter is an error."""
    d = os.path.join(HERE, "feature-lanes.d")
    names = sorted(os.listdir(d)) if os.path.isdir(d) else []
    bad = [n for n in names if len(n) != 1 or not n.islower()]
    if bad:
        raise SystemExit("ci/netlab/feature-lanes.d: file names must be one lowercase lane letter, got %s" % bad)
    return tuple("lane-%s-" % n for n in names)


FEATURE_LANES = feature_lanes()
LAN_TESTS = ("lan-services-test.sh", "vpn-services-test.sh", "ha-services-test.sh", "ha-sync-test.sh", "ha-sync-v2-test.sh", "ha-update-test.sh", "ha-units-test.sh", "update-undo-test.sh",
             "segmentation-dns-services-test.sh")
DEFAULT_WEIGHT = 60


def units():
    scn = []
    for pat in ("lane-*.sh", "journey-*.sh", "failure-*.sh", "upgrade-*.sh"):
        scn += sorted(glob.glob(os.path.join(HERE, pat)))
    core = [s for s in scn if not os.path.basename(s).startswith(FEATURE_LANES)]
    feat = [s for s in scn if os.path.basename(s).startswith(FEATURE_LANES)]
    out = [("scn", "ci/netlab/" + os.path.basename(p)) for p in core + feat]
    out += [("lan", init, t) for t in LAN_TESTS for init in ("openrc", "systemd")]
    return out


def key(u):
    return u[1].split("/")[-1] if u[0] == "scn" else "lan:%s:%s" % (u[1], u[2])


def shards(n):
    w = json.load(open(os.path.join(HERE, "shard-weights.json")))["weights"]
    order = units()
    pos = {u: i for i, u in enumerate(order)}
    bins = [[] for _ in range(n)]
    load = [0] * n
    for u in sorted(order, key=lambda u: (-w.get(key(u), DEFAULT_WEIGHT), key(u))):
        i = min(range(n), key=lambda j: (load[j], j))
        bins[i].append(u)
        load[i] += w.get(key(u), DEFAULT_WEIGHT)
    return [sorted(b, key=pos.get) for b in bins], load


def main(argv):
    if argv[:1] == ["--check"]:
        n = int(argv[1])
        bins, load = shards(n)
        flat = [u for b in bins for u in b]
        assert sorted(flat) == sorted(units()) and len(flat) == len(set(flat)), "shards are not a partition"
        print("ok: %d units in %d shards, loads (s): %s" % (len(flat), n, load))
        return 0
    n, i = int(argv[0]), int(argv[1])
    bins, _ = shards(n)
    for u in bins[i - 1]:
        print(" ".join(u))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
