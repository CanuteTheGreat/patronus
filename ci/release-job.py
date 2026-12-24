#!/usr/bin/env python3
"""The weekly Patronus release job: cuts a release when there is something to release, otherwise skips and says why.

  ci/release-job.py [--dry-run] [--repo URL] [--work DIR] [--gates FILE] [--no-upgrade-gate]

Run by agents (a user systemd timer, Tuesday 08:17 Pacific), never by asking the owner. What it decides, in order; the
first failing check ends the run with `SKIP: <reason>` (exit 0, a skip is a normal outcome) and nothing is changed:

  1. something user-visible changed since the last release tag: a commit that touches the shipped product
     (crates/, the Gentoo packages, the embedded and image overlays) and is not CI, test, docs or churn;
  2. main is green: the newest rust-ci.yml run of the head commit succeeded;
  3. the upgrade gate passes (~/.ctg/scripts/upgrade-gate.py patronus: blocked, red, stale or MISSING rows stop it);
  4. when docs/release-prep/NEXT-RELEASE.json names a version newer than the last tag (a prepared release such as 0.3.0),
     that release is the one to cut, with its prepared notes, and the extra gates listed in the gates file must hold.

The number: the last release's patch + 1, or the minor + 1 (patch 0) when the changes are bigger:
  * a commit with the trailer `Release: minor`, or a subject starting `feat:`/`feature:`, or
  * a line starting `minor:` that RELEASE-NOTES.md ("## Next") gained since the last release.
`Release: none` on a commit marks it as not user-visible. Pre-1.0 a breaking change is a minor release too.

The notes: the plain bullets RELEASE-NOTES.md ("## Next") gained since the last release, then one plain line per other
user-visible change (prefix and ids removed, at most 15, the rest counted). They are kept as docs/release-notes/X.Y.Z.md and
become the CHANGELOG section (ci/changelog.py).

The cut (all through the normal landing train, no pull request): release commit (version, notes, changelog) on branch
release/vX.Y.Z -> ff-merge-when-green.sh -> annotated tag on the landed commit -> push the tag (release.yml then builds the
archives, signatures and the stable ISO). Dailies go on separately and are marked daily (ci/buildinfo.sh).
"""
import argparse, importlib.util, json, os, re, shutil, subprocess, sys, urllib.request

REPO_URL = "ssh://git@git.canutethegreat.com/CanuteTheGreat/patronus.git"
API = "https://git.canutethegreat.com/api/v1/repos/CanuteTheGreat/patronus"
HOME = os.path.expanduser("~")
PRODUCT = ("crates/", "Cargo.toml", "gentoo/net-firewall/", "gentoo/net-misc/", "gentoo/acct-user/", "gentoo/acct-group/",
           "gentoo/sec-keys/", "gentoo/live-iso/project/", "ci/embedded-aarch64/ax1800/overlay", "ci/embedded-mips/slate/overlay",
           "ci/embedded-common/", "profiles/")
SEMVER = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")


def sh(*a, cwd=None, check=True, env=None):
    r = subprocess.run(a, cwd=cwd, text=True, capture_output=True, env=env)
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(a)}: {r.stderr.strip() or r.stdout.strip()}")
    return r.stdout.strip()


def skip(why):
    print(f"SKIP: {why}")
    sys.exit(0)


def load_changelog_module(root):
    spec = importlib.util.spec_from_file_location("changelog", os.path.join(root, "ci", "changelog.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def last_release(root):
    tags = [t for t in sh("git", "tag", "--merged", "origin/main", cwd=root).split() if SEMVER.match(t)]
    if not tags:
        skip("no release tag exists yet")
    return max(tags, key=lambda t: tuple(map(int, SEMVER.match(t).groups())))


def next_notes(root, ref):
    """Bullets under '## Next' of RELEASE-NOTES.md at `ref`."""
    try:
        text = sh("git", "show", f"{ref}:RELEASE-NOTES.md", cwd=root)
    except RuntimeError:
        return []
    m = re.search(r"^## Next\s*\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    return [l.strip()[2:].strip() for l in (m.group(1) if m else "").splitlines() if l.strip().startswith("- ")]


def user_visible_commits(root, last, cl):
    out = []
    log = sh("git", "log", "--no-merges", "--format=%H%x1f%an%x1f%s%x1f%b%x1e", f"{last}..origin/main", cwd=root)
    leaks = cl.leak_scanner()
    for rec in log.split("\x1e"):
        rec = rec.strip()
        if not rec:
            continue
        parts = rec.split("\x1f") + ["", "", "", ""]  # str.strip() eats a trailing \x1f of an empty body
        sha, author, subject, body = parts[:4]
        if author in cl.SKIP_AUTHORS or cl.SKIP_SUBJECT.search(subject) or leaks(subject):
            continue
        if re.search(r"^Release:\s*none\s*$", body, re.M | re.I):
            continue
        title, text = cl.classify(subject)
        if not title:
            continue
        files = sh("git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha, cwd=root).splitlines()
        if not any(f.startswith(PRODUCT) for f in files):
            continue
        minor = bool(re.search(r"^Release:\s*minor\s*$", body, re.M | re.I)) or bool(re.match(r"(feat|feature)(\([^)]*\))?!?:", subject, re.I))
        out.append({"sha": sha, "subject": subject, "title": title, "text": text, "minor": minor})
    return out


def bump(last, minor):
    a, b, c = map(int, SEMVER.match(last).groups())
    return f"{a}.{b + 1}.0" if minor else f"{a}.{b}.{c + 1}"


def plain(text):
    text = re.sub(r"\s*\([0-9a-f]{7,40}\)\s*$", "", text.strip())
    text = text[0].upper() + text[1:] if text else text
    return text if text.endswith((".", "!", "?")) else text + "."


def write_notes(path, notes, commits):
    lines = [f"- {plain(n)}" for n in notes]
    seen = {plain(n).lower() for n in notes}
    extra = []
    for c in commits:
        p = plain(c["text"])
        if p.lower() not in seen:
            seen.add(p.lower())
            extra.append(p)
    room = max(0, 15 - len(lines))
    lines += [f"- {p}" for p in extra[:room]]
    if len(extra) > room:
        lines.append(f"- And {len(extra) - room} smaller improvements and fixes.")
    if not lines:
        lines = ["- Small fixes and improvements."]
    open(path, "w").write("### What changed\n\n" + "\n".join(lines) + "\n")
    return lines


def main_green():
    """Is main green? The newest FINISHED run of main's own checks: a push to main or a landing-train run (train/*, which
    vets what the train lands). Main moves every few minutes, so the head commit usually has no finished run yet; the
    release itself is then proven by the landing run of the release branch (ff-merge-when-green.sh waits for it).
    Returns (state, commit) of that run."""
    tok = ""
    for l in open(os.path.join(HOME, ".ctg/state/forgejo.env")):
        if l.startswith("FORGEJO_TOKEN="):
            tok = l.split("=", 1)[1].strip().strip("'\"")
    req = urllib.request.Request(f"{API}/actions/runs?workflow_id=rust-ci.yml", headers={"Authorization": f"token {tok}"})
    runs = json.load(urllib.request.urlopen(req, timeout=120)).get("workflow_runs", [])
    for r in runs:  # newest first
        ref = r.get("prettyref") or ""
        if r.get("status") in ("success", "failure") and (ref == "main" or ref.startswith("train/")):
            return r["status"], (r.get("commit_sha") or "")[:8]
    return "none", ""


def upgrade_gate(strict):
    gate = os.path.join(HOME, ".ctg/scripts/upgrade-gate.py")
    r = subprocess.run([sys.executable, gate, "patronus"], text=True, capture_output=True)
    out = (r.stdout + r.stderr).strip()
    # the gate may still be in report mode (never blocks): a WOULD BLOCK line is a block for a release all the same
    if r.returncode != 0 or "WOULD BLOCK" in out:
        return False, out
    if strict:  # a prepared minor release: no Patronus row may be anything but green (partial/unverified/missing included)
        m = json.load(open(os.path.join(HOME, ".ctg/state/upgrade-matrix.json")))
        bad = [f"{x['path'][:70]}: {x['status']}" for x in m["rows"] if x["project"] == "patronus" and x["status"] != "green"]
        if bad:
            return False, "; ".join(bad)
    return True, out


def check_gates(gates, root):
    """Extra conditions of a prepared release (private file on the job host). Returns the failed ones."""
    failed = []
    for g in gates:
        t, name = g["type"], g["name"]
        f = os.path.expanduser(g.get("file", ""))
        ok = False
        if t == "proof_commits_on_main":
            try:
                commits = json.load(open(f))["commits"]
                ok = bool(commits) and all(sh("git", "merge-base", "--is-ancestor", c, "origin/main", cwd=root, check=False) == "" and
                                           subprocess.run(["git", "merge-base", "--is-ancestor", c, "origin/main"], cwd=root).returncode == 0
                                           for c in commits)
            except (OSError, KeyError, ValueError):
                ok = False
        elif t == "git_grep_main":
            ok = subprocess.run(["git", "grep", "-q", g["pattern"], "origin/main", "--", *g.get("paths", ["."])], cwd=root).returncode == 0
        elif t == "json_true":
            try:
                ok = json.load(open(f)).get(g["key"]) is True
            except (OSError, ValueError):
                ok = False
        elif t == "json_accept_ha":
            # the kingscross-ha-r15 acceptance (lab-rehearsal.json): 5 full passes, 23 rollback steps, 100+ cycles, no
            # overlap, no-owner time inside its bound, the hand-off race provoked 20+ times and always fine
            try:
                p = json.load(open(f))
                ok = (p["full_passes"] >= 5 and p["failed_runs"] == [] and p["rollback_steps_passed"] == p["rollback_steps_total"] >= 23
                      and p["cycles"] >= 100 and p["cycle_failures"] == 0 and p["max_wan_overlap_frames"] == 0
                      and p["max_no_owner_s"] <= p["no_owner_bound_s"] <= 30 and p["no_owner_over_bound"] == 0
                      and p["handoff_race_provoked"] >= 20 and p["handoff_race_ok"] == p["handoff_race_provoked"]
                      and p["live_version_update_rehearsed"] is True)
            except (OSError, KeyError, ValueError, TypeError):
                ok = False
        elif t == "file_contains":
            try:
                ok = re.search(g["pattern"], open(f).read()) is not None
            except OSError:
                ok = False
        if not ok:
            failed.append(name)
    return failed


def ensure_ebuild(root, tag, dry):
    """Every release tag has its stable ebuild on main (a copy of the live ebuild, which already builds a tagged release
    from `v${PV}`), and only the newest release plus the live ebuild stay (overlay rule). Added AFTER the tag exists so
    installed systems never see an ebuild whose source is not there yet."""
    ver = tag[1:]
    d = "gentoo/net-firewall/patronus"
    names = sh("git", "ls-tree", "--name-only", "origin/main", f"{d}/", cwd=root).splitlines()
    have = f"{d}/patronus-{ver}.ebuild" in names
    stale = [n for n in names if re.search(r"/patronus-\d+\.\d+\.\d+\.ebuild$", n) and not n.endswith(f"patronus-{ver}.ebuild")]
    if have and not stale:
        return
    print(f"ebuild step for {tag}: add={not have} drop={[os.path.basename(s) for s in stale]}")
    if dry:
        return
    branch = f"release/ebuild-{tag}"
    sh("git", "checkout", "-q", "-B", branch, "origin/main", cwd=root)
    if not have:
        shutil.copy(os.path.join(root, d, "patronus-9999.ebuild"), os.path.join(root, d, f"patronus-{ver}.ebuild"))
        sh("git", "add", f"{d}/patronus-{ver}.ebuild", cwd=root)
    for s in stale:
        sh("git", "rm", "-q", s, cwd=root)
    sh("git", "commit", "-q", "-m", f"gentoo: stable ebuild patronus-{ver} (the release tag {tag}); older release ebuilds removed", cwd=root)
    sh("git", "push", "-q", "origin", branch, cwd=root)
    land = subprocess.run([os.path.join(HOME, ".ctg/scripts/ff-merge-when-green.sh"), "patronus", branch], cwd=root,
                          env=dict(os.environ, WORKFLOW="rust-ci.yml"))
    if land.returncode:
        print(f"FAILED: landing {branch} ended with {land.returncode}; the next run retries the ebuild step")
        sys.exit(1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true", help="decide and print, change nothing")
    ap.add_argument("--repo", default=REPO_URL)
    ap.add_argument("--work", default=os.path.join(HOME, ".ctg/cache/release-job/patronus"))
    ap.add_argument("--gates", default=os.path.join(HOME, ".config/ctg-jobs/patronus-release-gates.json"))
    ap.add_argument("--no-upgrade-gate", action="store_true", help="tests only")
    a = ap.parse_args()

    shutil.rmtree(a.work, ignore_errors=True)
    os.makedirs(os.path.dirname(a.work), exist_ok=True)
    sh("git", "clone", "-q", a.repo, a.work)
    root = a.work
    sh("git", "fetch", "-q", "--tags", "origin", cwd=root)
    head = sh("git", "rev-parse", "origin/main", cwd=root)
    cl = load_changelog_module(root)
    last = last_release(root)
    print(f"last release {last}; main {head[:8]}")
    ensure_ebuild(root, last, a.dry_run)

    prepared = None
    try:
        prepared = json.loads(sh("git", "show", "origin/main:docs/release-prep/NEXT-RELEASE.json", cwd=root))
        if tuple(map(int, prepared["version"].split("."))) <= tuple(map(int, SEMVER.match(last).groups())):
            prepared = None  # already released
    except RuntimeError:
        pass

    commits = user_visible_commits(root, last, cl)
    notes = next_notes(root, "origin/main")
    old = set(next_notes(root, last))
    new_notes = [n for n in notes if n not in old]
    if not commits and not new_notes and not prepared:
        skip(f"nothing user-visible changed since {last}")

    if prepared:
        version, minor = prepared["version"], True
        print(f"prepared release {version} ({prepared.get('why', 'prepared')})")
    else:
        minor = any(c["minor"] for c in commits) or any(n.lower().startswith("minor:") for n in new_notes)
        version = bump(last, minor)
        new_notes = [re.sub(r"^minor:\s*", "", n, flags=re.I) for n in new_notes]
    print(f"{len(commits)} user-visible change(s); next version {version} ({'minor' if minor else 'patch'})")

    gate_failed = []
    if prepared:
        gates = []
        try:
            gates = json.load(open(a.gates)).get(version, [])
        except (OSError, ValueError):
            gate_failed.append(f"gates file {a.gates} is missing or unreadable")
        gate_failed += check_gates(gates, root)
        if gate_failed:
            skip(f"{version} is prepared but not all conditions hold; missing: " + "; ".join(gate_failed))

    status, green_at = main_green()
    if status != "success":
        skip(f"main is not green (its newest finished check, at {green_at or 'no commit'}: {status})")
    print(f"main is green (newest finished check at {green_at})")
    if not a.no_upgrade_gate:
        ok, why = upgrade_gate(strict=bool(prepared))
        if not ok:
            skip(f"the upgrade gate does not pass: {why[:400]}")

    if a.dry_run:
        print(f"DRY RUN: would cut v{version} from {head[:8]}")
        return

    branch = f"release/v{version}"
    sh("git", "checkout", "-q", "-B", branch, "origin/main", cwd=root)
    notes_file = os.path.join(root, ".release-notes.tmp")
    if prepared:
        shutil.copy(os.path.join(root, prepared["notes"]), notes_file)
    else:
        write_notes(notes_file, new_notes, commits)
    env = dict(os.environ, RELEASE_NOTES_FILE=notes_file, RELEASE_SIGN="1" if os.environ.get("RELEASE_SIGN") else "0",
               FORGEJO_TOKEN=open(os.path.join(HOME, ".ctg/state/forgejo.env")).read().split("FORGEJO_TOKEN=")[1].split()[0].strip("'\""))
    # release.sh insists on branch main and HEAD == origin/main: run it on a local main at the same commit, then move
    # the release commit to the release branch (the tag it makes is dropped; the tag goes on the landed commit)
    sh("git", "checkout", "-q", "-B", "main", "origin/main", cwd=root)
    sh("bash", "ci/release.sh", version, cwd=root, env=env)
    sh("git", "tag", "-d", f"v{version}", cwd=root)
    sh("git", "branch", "-f", branch, "HEAD", cwd=root)
    sh("git", "push", "-q", "origin", branch, cwd=root)
    land = subprocess.run([os.path.join(HOME, ".ctg/scripts/ff-merge-when-green.sh"), "patronus", branch], cwd=root,
                          env=dict(os.environ, WORKFLOW="rust-ci.yml"))
    if land.returncode:
        print(f"FAILED: landing {branch} ended with {land.returncode} (3 = main moved: the next run starts again from the new main)")
        sys.exit(1)
    sh("git", "fetch", "-q", "origin", cwd=root)
    landed = sh("git", "rev-parse", branch if False else "HEAD", cwd=root)
    if sh("git", "merge-base", "--is-ancestor", landed, "origin/main", cwd=root, check=False) != "" or \
            subprocess.run(["git", "merge-base", "--is-ancestor", landed, "origin/main"], cwd=root).returncode:
        print("FAILED: the release commit is not on main after landing")
        sys.exit(1)
    sh("git", "tag", "-a", "-m", f"Patronus v{version}", f"v{version}", landed, cwd=root)
    sh("git", "push", "-q", "origin", f"v{version}", cwd=root)
    print(f"RELEASED v{version} at {landed[:8]}")


if __name__ == "__main__":
    main()
