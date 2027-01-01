#!/usr/bin/env python3
"""check-image-triggers.py: the 'full router/AP firmware image builds at most once a WEEK' policy as a test (Ron 2026-12-07, sibling of check-iso-triggers.py).
 - embedded-images-nightly.yml exists: schedule (exactly one cron, once a week) + workflow_dispatch only, builds ax1800 (openrc+systemd) and slate-nor,
   every build step wrapped by the stall guard, no wall-clock cap below 1440 min, scheduled runs share the concurrency group of live-iso-nightly.yml
   (so the images start only after the ISO nightly) while a dispatch gets a per-branch group (on-demand trial image of one sha starts at once);
 - NO other workflow builds a full image on push/branch/PR/schedule: a workflow that runs ci-docker.sh build|qemu|rollback, nor-ci.sh, assemble.sh or
   build-owrt.sh may only trigger on workflow_dispatch (the nightly itself excepted);
 - the cheap per-push workflows (embedded-aarch64.yml, embedded-router-guards.yml) still exist and still carry their tooling jobs.
Usage: check-image-triggers.py [workflows-dir]   exit 1 on a violation."""
import glob, os, re, sys
try:
    import yaml
except ImportError:
    print("PyYAML missing: install python3-yaml"); sys.exit(2)
WF = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".forgejo", "workflows")
bad = []
def on_of(path):
    d = yaml.safe_load(open(path))
    on = d.get(True, d.get("on"))
    return d, (on if isinstance(on, dict) else {x: {} for x in ([on] if isinstance(on, str) else on)})
NIGHTLY = os.path.join(WF, "embedded-images-nightly.yml")
BUILD = re.compile(r"ci-docker\.sh\s+(build|qemu|rollback)|nor-ci\.sh|/assemble\.sh|\bassemble\.sh|build-owrt\.sh")
if not os.path.exists(NIGHTLY):
    bad.append("embedded-images-nightly.yml missing")
else:
    d, on = on_of(NIGHTLY); t = open(NIGHTLY).read()
    sch = on.get("schedule") or []
    if len(sch) != 1: bad.append(f"image nightly: needs exactly one cron, has {len(sch)}")
    elif not re.fullmatch(r"\d+ \d+ \* \* [0-6]", sch[0]["cron"].strip()): bad.append(f"image nightly: cron must be once a WEEK (m h * * <weekday>), got {sch[0]['cron']}")
    if set(on) - {"schedule", "workflow_dispatch"}: bad.append(f"image nightly: only schedule + workflow_dispatch allowed, has {sorted(on)}")
    if "workflow_dispatch" not in on: bad.append("image nightly: no workflow_dispatch (the on-demand trial image path)")
    jobs = d.get("jobs") or {}
    # one job per image (no matrix): a dispatch with `only=` leaves the others SKIPPED (a matrix job would report success without building), which is what
    # the rollout proof gate (~/.ctg/scripts/image-proof-gate.sh) relies on
    # Forgejo's workflow parser reads `continue-on-error` as a bool: an expression there makes the whole workflow unparseable (every dispatch answers 500, the schedule cannot start)
    for m in re.finditer(r"continue-on-error:\s*\$\{\{", t): bad.append(f"image nightly: line {t[:m.start()].count(chr(10)) + 1}: continue-on-error must be true/false, not an expression (Forgejo cannot parse it)")
    for j in ("ax1800-openrc", "ax1800-systemd", "slate-nor", "ar750s-payload"):
        if j not in jobs: bad.append(f"image nightly: job {j} missing")
        elif f"'{j}'" not in str(jobs[j].get("if", "")): bad.append(f"image nightly: job {j} has no `only` filter in its job-level if")
        elif "event_name == 'schedule'" not in str(jobs[j].get("if", "")): bad.append(f"image nightly: job {j}: the job-level if must say event_name == 'schedule' || ... (github.event.inputs is null on a scheduled run)")
        if "matrix" in str((jobs.get(j) or {}).get("strategy", "")): bad.append(f"image nightly: job {j} must not use a matrix")
    for m in re.finditer(r"run:\s*(bash ci/embedded-aarch64/ax1800/ci-docker\.sh (build|qemu|rollback)|bash /tmp/src/ci/embedded-mips/slate/nor-ci\.sh)", t):
        bad.append(f"image nightly: build step not wrapped by iso-stall-guard.sh: {m.group(1)}")
    if "iso-stall-guard.sh" not in t: bad.append("image nightly: no stall guard")
    for m in re.finditer(r"timeout-minutes:\s*(\d+)", t):
        if int(m.group(1)) < 1440: bad.append(f"image nightly: wall-clock cap timeout-minutes: {m.group(1)}")
    cg = (d.get("concurrency") or {}).get("group", "")
    if "patronus-nightly-heavy-" not in cg or "'sched'" not in cg or "github.ref" not in cg: bad.append(f"image nightly: concurrency group must serialise scheduled runs behind the ISO nightly and give dispatches a per-branch group (not the scheduled one), got {cg!r}")
    iso = os.path.join(WF, "live-iso-nightly.yml")
    if os.path.exists(iso):
        icg = (yaml.safe_load(open(iso)).get("concurrency") or {}).get("group", "")
        if "patronus-nightly-heavy-" not in icg or "'sched'" not in icg: bad.append(f"live-iso-nightly.yml does not share the scheduled concurrency group: {icg!r}")
for f in glob.glob(os.path.join(WF, "*.y*ml")):
    n = os.path.basename(f)
    if n == "embedded-images-nightly.yml": continue
    t = "\n".join(l for l in open(f).read().splitlines() if not l.lstrip().startswith("#"))   # comments may name the scripts
    if BUILD.search(t):
        d, on = on_of(f)
        if set(on) - {"workflow_dispatch"}: bad.append(f"{n}: builds a full image outside the nightly with triggers {sorted(on)} (only workflow_dispatch allowed)")
for n, job in (("embedded-aarch64.yml", "tooling"), ("embedded-router-guards.yml", "slate-tooling")):
    p = os.path.join(WF, n)
    if not os.path.exists(p): bad.append(f"{n} missing (the cheap per-push image guards)")
    elif job not in (yaml.safe_load(open(p)).get("jobs") or {}): bad.append(f"{n}: cheap guard job {job} missing")
# The publish token (UPDATE_PUBLISH_TOKEN, Forgejo package write) exists only in a step that runs on main: every step that names it needs github.ref == 'refs/heads/main'
# in its own `if`, and it is never in a job-level or workflow-level env (that would hand it to every step, on every ref). A release tag would have to be named here explicitly.
GUARD = re.compile(r"github\.ref\s*==\s*'refs/heads/main'")
for f in sorted(glob.glob(os.path.join(WF, "*.yml"))):
    n = os.path.basename(f)
    try: d = yaml.safe_load(open(f)) or {}
    except Exception as e: bad.append(f"{n}: not parseable ({e})"); continue
    if "UPDATE_PUBLISH_TOKEN" in str(d.get("env", "")): bad.append(f"{n}: UPDATE_PUBLISH_TOKEN in the workflow-level env (every step, every ref would get it)")
    for jn, job in (d.get("jobs") or {}).items():
        if "UPDATE_PUBLISH_TOKEN" in str(job.get("env", "")): bad.append(f"{n}: job {jn}: UPDATE_PUBLISH_TOKEN in the job-level env (every step, every ref would get it)")
        for i, st in enumerate(job.get("steps") or []):
            if "UPDATE_PUBLISH_TOKEN" in str(st) and not GUARD.search(str(st.get("if", ""))):
                bad.append(f"{n}: job {jn}: step '{st.get('name', i)}' gets UPDATE_PUBLISH_TOKEN without `github.ref == 'refs/heads/main'` in its if")
for b in bad: print("VIOLATION:", b)
print("image trigger policy:", "FAIL" if bad else "ok")
sys.exit(1 if bad else 0)
