#!/usr/bin/env python3
"""Size report for pushes that change the web UI or the embedded tier. Cheap: no build, only the files of the commit and its base.

What it prints (markdown, also to $GITHUB_STEP_SUMMARY):
  1. the 16 MiB NOR budget (profiles/hw/ath79-gl-ar750s.toml [nor]) and the last measured nightly numbers (ci/size-budget.json)
  2. web UI assets, per group, raw / gzip / xz, this commit vs. its base (templates, static, ui2 pages, ui-kit); which of them the router image contains
  3. embedded-tier files (overlays, scripts) the same way
  4. NEW always-built Rust modules in the crates the router image compiles (`pub mod x;` with no cfg(feature) in front): this is how the
     certificate manager (+0.7 MB of the binary, 2026-12-24) went into the NOR image unseen
  5. the router feature lists (nor-ci.sh, Slate and AX1800 stage scripts) checked against ci/size-budget.json "nor_forbidden_features"

Exit 1 only for things that are certain without a build: a forbidden feature in the NOR feature list, or an asset group over its cap.
Everything estimated is a WARNING (the nightly "NOR tier size budget" job is the real gate; this makes growth visible on the branch).
Usage: size-report.py [--base REV] [--head REV]   (default: head = HEAD, base = merge-base with origin/main, or HEAD~1 on main)
"""
import argparse, gzip, json, lzma, os, re, subprocess, sys

ROOT = subprocess.check_output(["git", "rev-parse", "--show-toplevel"], text=True).strip()
os.chdir(ROOT)


def git(*a, check=True):
    r = subprocess.run(["git", *a], capture_output=True)
    if check and r.returncode:
        raise SystemExit("git %s: %s" % (" ".join(a), r.stderr.decode()[:300]))
    return r.stdout


def files_at(rev, prefixes):
    out = git("ls-tree", "-r", "-z", "--long", rev, "--", *prefixes, check=False).decode()
    res = {}
    for ent in filter(None, out.split("\0")):
        meta, path = ent.split("\t", 1)
        res[path] = meta.split()[2]  # blob sha
    return res


_cache = {}


def blob(sha):
    if sha not in _cache:
        _cache[sha] = git("cat-file", "blob", sha)
    return _cache[sha]


def sizes(rev, prefixes, pred=lambda p: True):
    raw = gz = xz = n = 0
    for p, sha in files_at(rev, prefixes).items():
        if not pred(p):
            continue
        b = blob(sha)
        raw += len(b); n += 1
        gz += len(gzip.compress(b, 9, mtime=0)); xz += len(lzma.compress(b, preset=6))
    return n, raw, gz, xz


def kib(x):
    return "%.1f" % (x / 1024)


def delta(a, b):
    d = (b - a) / 1024
    return ("+%.1f" % d) if d > 0 else ("%.1f" % d)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--head", default="HEAD"); ap.add_argument("--base", default="")
    a = ap.parse_args()
    head = git("rev-parse", a.head).decode().strip()
    base = a.base
    if not base:
        mb = git("merge-base", head, "origin/main", check=False).decode().strip()
        base = mb if mb and mb != head else git("rev-parse", head + "~1", check=False).decode().strip()
    budget = json.load(open("ci/size-budget.json"))
    out, warn, fail = [], [], []
    P = out.append
    P("## Size report `%s` vs base `%s`\n" % (head[:8], base[:8]))

    # 1. budget
    nor = budget["nor"]
    prof = open("profiles/hw/ath79-gl-ar750s.toml").read()
    def tv(k):
        m = re.search(r"^%s\s*=\s*(\d+)" % k, prof, re.M); return int(m.group(1)) if m else None
    fw, dmin, margin = tv("firmware_kib"), tv("data_min_kib"), tv("margin_kib")
    last = nor["last_measured"]
    P("### 16 MiB NOR budget (GL-AR750S NOR-only, OpenRC)")
    P("firmware partition %s KiB = kernel %s + root + settings %s; margin wanted %s KiB; **goal free %s KiB**\n" % (fw, last["kernel_kib"], dmin, margin, nor["goal_free_kib"]))
    free = fw - last["kernel_kib"] - dmin - last["root_kib"]
    P("| | root KiB | free KiB | measured |\n|---|---|---|---|\n| last recorded nightly/hand build (`ci/size-budget.json`) | %s | %s | %s (%s) |\n" % (last["root_kib"], free, last["date"], last["sha"]))
    P("The real gate is the nightly job *NOR tier size budget*; this report only shows growth early. Rule of thumb measured 2026-12-24: 1 KiB of new always-built Rust source costs about 0.65 KiB of squashfs; 1 MiB of binary costs ~290 KiB.\n")
    if free < margin:
        warn.append("the last recorded NOR build is below the wanted margin (%d < %d KiB)" % (free, margin))

    # 2. web assets
    groups = [("templates (askama, compiled into the binary)", ["crates/patronus-web/templates"], True),
              ("static (served files)", ["crates/patronus-web/static"], True),
              ("ui2 pages: JS", ["crates/patronus-web/ui2"], False),
              ("ui-kit: CSS/JS", ["crates/patronus-web/ui-kit"], False),
              ("ui2 Rust (shell, lanes, menu)", ["crates/patronus-web/src/ui2"], False)]
    P("### Web UI assets (bytes of the files; router image = built with the NOR feature list below)")
    P("| group | in NOR image | files | raw KiB | gzip KiB | xz KiB | Δ raw | Δ xz |\n|---|---|---|---|---|---|---|---|")
    for name, pre, innor in groups:
        bn, br, bg, bx = sizes(base, pre)
        hn, hr, hg, hx = sizes(head, pre)
        P("| %s | %s | %d | %s | %s | %s | %s | %s |" % (name, "yes" if innor else "no (feature ui-v2 off)", hn, kib(hr), kib(hg), kib(hx), delta(br, hr), delta(bx, hx)))
        cap = budget["asset_caps_kib"].get(pre[0])
        if cap and hr / 1024 > cap:
            fail.append("%s is %s KiB raw, over its cap of %d KiB (ci/size-budget.json asset_caps_kib): trim it or raise the cap with the reason" % (pre[0], kib(hr), cap))
    P("")

    # 3. embedded tier files
    tier = [("Slate overlays + scripts", ["ci/embedded-mips/slate"]), ("shared embedded files", ["ci/embedded-common"]), ("AX1800 overlays + scripts", ["ci/embedded-aarch64/ax1800"])]
    P("### Embedded tier files (all of them are not in the image; overlays are)")
    P("| group | files | raw KiB | xz KiB | Δ raw |\n|---|---|---|---|---|")
    for name, pre in tier:
        bn, br, bg, bx = sizes(base, pre); hn, hr, hg, hx = sizes(head, pre)
        P("| %s | %d | %s | %s | %s |" % (name, hn, kib(hr), kib(hx), delta(br, hr)))
    P("")

    # 4. new always-built modules
    P("### New always-built Rust modules in router crates")
    crates = ["patronus-network/src/lib.rs", "patronus-firewall/src/lib.rs", "patronus-config/src/lib.rs", "patronus-core/src/lib.rs",
              "patronus-web/src/lib.rs", "patronus-web/src/routes/api/mod.rs", "patronus-web/src/state/mod.rs", "patronus-cli/src/commands/mod.rs"]
    def mods(rev, path):
        t = git("show", "%s:crates/%s" % (rev, path), check=False).decode().splitlines()
        res, gated = set(), False
        for ln in t:
            s = ln.strip()
            if s.startswith("#[cfg") or s.startswith("#[cfg_attr"):
                gated = True; continue
            m = re.match(r"pub mod (\w+)\s*;", s)
            if m:
                if not gated: res.add(m.group(1))
                gated = False
            elif s and not s.startswith("#") and not s.startswith("//"):
                gated = False
        return res
    found = []
    for c in crates:
        new = mods(head, c) - mods(base, c)
        d = os.path.dirname("crates/" + c)
        for m in sorted(new):
            if m in budget.get("gated_inside", []):
                continue
            cand = [os.path.join(d, m + ".rs"), os.path.join(d, m, "mod.rs")]
            sz = 0
            for p in cand:
                r = git("cat-file", "-s", "%s:%s" % (head, p), check=False).decode().strip()
                if r.isdigit(): sz = int(r)
            for p in files_at(head, [os.path.join(d, m)]).items():
                sz += len(blob(p[1])) if p[0] != cand[0] else 0
            found.append((c.split("/")[0], m, sz))
    if found:
        P("| crate | module | source KiB | est. squashfs KiB if it reaches the NOR image |\n|---|---|---|---|")
        for cr, m, sz in found:
            P("| %s | `%s` | %s | ~%.0f |" % (cr, m, kib(sz), sz / 1024 * 0.65))
        warn.append("new module(s) with no `#[cfg(feature = ...)]`: %s. If the router image does not need them, put them behind a Cargo feature that nor-ci.sh leaves out (see `certs`)" % ", ".join("%s::%s" % (c.replace("patronus-", ""), m) for c, m, _ in found))
    else:
        P("none")
    P("")

    # 5. feature lists
    P("### Router feature lists")
    lists = {}
    def feats(path, pat):
        s = open(path).read(); m = re.search(pat, s); return m.group(1).split(",") if m else None
    lists["NOR (nor-ci.sh)"] = feats("ci/embedded-mips/slate/nor-ci.sh", r"NOR_CI_FEATURES:-([a-z0-9,\-]+)\}")
    lists["Slate NAND (stage-patronus.sh)"] = feats("ci/embedded-mips/slate/stage-patronus.sh", r"CLI_FEATURES:-([a-z0-9,\-]+)\}")
    lists["AX1800 (stage-patronus.sh)"] = feats("ci/embedded-aarch64/ax1800/stage-patronus.sh", r"CLI_FEATURES:-([a-z0-9,\-]+)\}")
    for k, v in lists.items():
        P("- %s: `%s`" % (k, ",".join(v) if v else "?"))
        if v is None:
            warn.append("cannot read the %s feature list" % k)
    nor_f = lists["NOR (nor-ci.sh)"] or []
    for f in budget["nor_forbidden_features"]:
        if f in nor_f:
            fail.append("feature `%s` is in the NOR feature list (ci/size-budget.json nor_forbidden_features): it does not fit the 16 MiB NOR image" % f)
    P("")
    P("### Result")
    for w in warn: P("- WARNING: " + w)
    for f in fail: P("- FAIL: " + f)
    if not warn and not fail: P("- ok")
    text = "\n".join(out) + "\n"
    print(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        open(os.environ["GITHUB_STEP_SUMMARY"], "a").write(text)
    for w in warn: print("::warning::" + w)
    for f in fail: print("::error::" + f)
    return 1 if fail else 0


sys.exit(main())
