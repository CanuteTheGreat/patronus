#!/usr/bin/env python3
"""One small file per CI lane, so adding a lane never edits a shared file (rust-ci.yml, a long `&&` chain, ...).

  ci/lanes/<target>.d/<NN-name>.lane      a bash snippet; first non-blank line is its header:  # lane: <target> <what it proves>
  ci/lanes/run.py <target>                run every lane of the target (bash -euo pipefail, repo root, env of the step);
                                          every lane runs even when one fails; exit 1 if any failed
  ci/lanes/run.py --check                 RED unless every lane file is picked up: wrong extension, missing/mismatched header,
                                          a <target>.d no workflow step runs (`ci/lanes/run.py <target>`), a workflow step that
                                          names a target without lanes, a target dir with no lane
  ci/lanes/run.py --list <target>         lane names (one per line)

Targets (the workflow step that runs them): lint = rust-ci.yml job `lint`, image = job `gentoo-docker-build` (after the image is built;
$IMAGE is patronus/web:<sha>). A lane that is not run is never silent: --check is itself lane lint/00-lanes-check.lane.
"""
import glob, os, re, subprocess, sys

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
LANES = os.path.join(ROOT, "ci", "lanes")
HEADER = re.compile(r"^#\s*lane:\s*(\w+)\s+\S")
STEP = re.compile(r"ci/lanes/run\.py\s+(?!--)(\w+)")


def files(target):
    d = os.path.join(LANES, target + ".d")
    return sorted(os.path.join(d, f) for f in os.listdir(d)) if os.path.isdir(d) else []


def header_problem(path, target):
    if not path.endswith(".lane"):
        return "%s: not a *.lane file, so nothing would run it" % rel(path)
    if os.path.islink(path) or not os.path.isfile(path):
        return "%s: not a regular file" % rel(path)
    first = next((l for l in open(path) if l.strip() and not l.startswith("#!")), "")
    m = HEADER.match(first.strip())
    if not m:
        return "%s: first line must be '# lane: %s <what it proves>'" % (rel(path), target)
    if m.group(1) != target:
        return "%s: header says target %s but the file is in %s.d" % (rel(path), m.group(1), target)
    return None


def rel(p):
    return os.path.relpath(p, ROOT)


def workflow_targets():
    seen = {}
    for w in glob.glob(os.path.join(ROOT, ".forgejo", "workflows", "*.yml")):
        for t in STEP.findall(open(w).read()):
            seen.setdefault(t, os.path.basename(w))
    return seen


def check():
    bad = []
    on_disk = sorted(os.path.basename(d)[:-2] for d in glob.glob(os.path.join(LANES, "*.d")) if os.path.isdir(d))
    stray = [f for f in os.listdir(LANES) if f not in ("run.py", "test_lanes.py", "README.md", "__pycache__") and not f.endswith(".d")]
    bad += ["ci/lanes/%s: stray entry (lanes live in ci/lanes/<target>.d/)" % f for f in stray]
    wf = workflow_targets()
    for t in on_disk:
        fs = files(t)
        if not any(f.endswith(".lane") for f in fs):
            bad.append("ci/lanes/%s.d has no *.lane file" % t)
        if t not in wf:
            bad.append("ci/lanes/%s.d: no workflow step runs `ci/lanes/run.py %s`, its lanes would never run" % (t, t))
        bad += [p for p in (header_problem(f, t) for f in fs) if p]
    for t, w in sorted(wf.items()):
        if t not in on_disk:
            bad.append("%s runs `ci/lanes/run.py %s` but ci/lanes/%s.d does not exist" % (w, t, t))
    if bad:
        print("lane check FAILED:")
        for b in bad:
            print("  -", b)
        return 1
    print("lane check ok: %s" % ", ".join("%s=%d" % (t, len(files(t))) for t in on_disk))
    return 0


def run(target):
    fs = files(target)
    bad = [p for p in (header_problem(f, target) for f in fs) if p]
    if not fs or not any(f.endswith(".lane") for f in fs):
        bad.append("no lanes in ci/lanes/%s.d: an empty target is red, never green" % target)
    if bad:
        print("\n".join("##### LANE PROBLEM: " + b for b in bad))
        return 1
    failed, n = [], 0
    for f in fs:
        name = os.path.basename(f)[:-5]
        print("##### lane %s/%s" % (target, name), flush=True)
        n += 1
        rc = subprocess.run(["bash", "-euo", "pipefail", f], cwd=ROOT).returncode
        if rc:
            failed.append(name)
            print("##### lane %s/%s FAILED (exit %d)" % (target, name, rc), flush=True)
    print("##### lanes %s: %d ran, %d failed%s" % (target, n, len(failed), (": " + " ".join(failed)) if failed else ""))
    return 1 if failed else 0


def main(a):
    if a == ["--check"]:
        return check()
    if len(a) == 2 and a[0] == "--list":
        print("\n".join(os.path.basename(f)[:-5] for f in files(a[1])))
        return 0
    if len(a) == 1 and re.fullmatch(r"\w+", a[0]):
        return run(a[0])
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
