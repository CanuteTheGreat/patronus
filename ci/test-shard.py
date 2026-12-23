#!/usr/bin/env python3
"""Even shards of `cargo test --workspace --exclude patronus-ebpf`, packed by measured build time.

  test-shard.py N I        print `-p <crate>` and `--features crate/feature` arguments of shard I (1..N)
  test-shard.py --check N  prove the N shards are exactly the workspace minus patronus-ebpf, each crate once

The crate list comes from `cargo metadata`, so a new crate is in some shard by itself. Weights (seconds of test-profile
build, measured on landing run 56234) only decide how even the shards are; an unknown crate weighs DEFAULT.
"""
import json, subprocess, sys

EXCLUDE = {"patronus-ebpf"}
DEFAULT = 8
WEIGHTS = {"patronus-cli": 742, "patronus-sdwan": 129, "patronus-core": 116, "patronus-dashboard": 106,
           "patronus-bench": 93, "patronus-web": 60, "patronus-network": 30, "patronus-firewall": 24,
           "patronus-captiveportal": 21, "patronus-installer": 13, "patronus-operator": 11}


def crates():
    d = json.loads(subprocess.check_output(["cargo", "metadata", "--no-deps", "--format-version", "1"]))
    ids = set(d["workspace_members"])
    return sorted(p["name"] for p in d["packages"] if p["id"] in ids and p["name"] not in EXCLUDE)


def resolved_features():
    """crate -> features the WHOLE workspace turns on (what `cargo test --workspace` compiles with).

    A `-p` subset unifies features over the selected crates only, so a crate whose features are switched on by an
    unselected member (patronus-cli enables patronus-network/dhcp, ...) would silently lose the tests behind them.
    The shards therefore pass these explicitly as --features crate/feature."""
    d = json.loads(subprocess.check_output(["cargo", "metadata", "--format-version", "1"]))
    ws = set(d["workspace_members"])
    declared = {p["id"]: set(p["features"]) for p in d["packages"] if p["id"] in ws}
    names = {p["id"]: p["name"] for p in d["packages"]}
    out = {}
    for node in d["resolve"]["nodes"]:
        if node["id"] in ws:
            out[names[node["id"]]] = sorted(f for f in node["features"] if f in declared[node["id"]])
    return out


def shards(n):
    bins, load = [[] for _ in range(n)], [0] * n
    for c in sorted(crates(), key=lambda c: (-WEIGHTS.get(c, DEFAULT), c)):
        i = min(range(n), key=lambda j: (load[j], j))
        bins[i].append(c)
        load[i] += WEIGHTS.get(c, DEFAULT)
    return [sorted(b) for b in bins], load


if __name__ == "__main__":
    if sys.argv[1] == "--check":
        n = int(sys.argv[2])
        bins, load = shards(n)
        flat = [c for b in bins for c in b]
        assert sorted(flat) == crates() and len(flat) == len(set(flat)), "not a partition"
        print("ok: %d crates in %d shards, loads (s): %s" % (len(flat), n, load))
    else:
        bins, _ = shards(int(sys.argv[1]))
        mine = bins[int(sys.argv[2]) - 1]
        feats = resolved_features()
        flags = ["-p " + c for c in mine]
        fl = ["%s/%s" % (c, f) for c in mine for f in feats.get(c, [])]
        if fl:
            flags.append("--features " + ",".join(fl))
        print(" ".join(flags))
