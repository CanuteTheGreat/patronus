#!/usr/bin/env python3
"""Proof that ci/feature-sync.py is red when one side changes alone (stdlib only, seconds, no build).

Each case copies the inputs of the check (the pinned route table, route areas, command surface, the page
sources, surface/) into a scratch tree, changes ONE thing, and runs the check on the copy:

  1 a route without a file                     -> red        (API changed alone)
  2 a command without a file                   -> red        (command changed alone)
  3 a page that starts to call a command-less route -> red   (page changed alone: file out of date)
  4 a command removed that a file still names  -> red
  5 a new gap without a priority / above the ratchet -> red
  6 an exception whose review_by date has passed -> red
  7 both sides added together and linked        -> green
  8 two branches, each adding one route, merge without a conflict and stay green
  9 a page form whose default differs from the command's default -> red   (defaults compared, both directions)
 10 a command default changed alone                             -> red
 11 a form that gains a default the list does not know          -> green, only a note (surface/DEFAULTS is the reviewer list, generated)
"""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
CHECK = HERE / "ci/feature-sync.py"
INPUTS = [
    "ci", "surface",
    "crates/patronus-web/tests/golden",
    "crates/patronus-cli/tests/golden/cli-surface.txt",
    "crates/patronus-cli/tests/truthful.rs",
]
PAGES = ["templates", "ui2/js", "static", "ui-kit"]


def tree(dst):
    for item in INPUTS:
        src = HERE / item
        out = dst / item
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(src, out, ignore=shutil.ignore_patterns("__pycache__")) if src.is_dir() else shutil.copy(src, out)
    for d in PAGES:
        shutil.copytree(HERE / "crates/patronus-web" / d, dst / "crates/patronus-web" / d)
    # the svc slugs are read from the sources: a small stand-in with the real slugs
    stand = dst / "crates/patronus-network/src"
    stand.mkdir(parents=True)
    slugs = subprocess.run(
        ["grep", "-rhoE", r'slug: "[a-z0-9-]+"', str(HERE / "crates/patronus-network/src")], capture_output=True, text=True
    ).stdout
    (stand / "svc.rs").write_text(slugs)


def run(root, *args):
    env = dict(os.environ, FEATURE_SYNC_ROOT=str(root))
    return subprocess.run([sys.executable, str(CHECK), *args], capture_output=True, text=True, env=env)


def edit(root, rel, fn):
    p = root / rel
    p.write_text(fn(p.read_text()))


ROUTES = "crates/patronus-web/tests/golden/route-table.txt"
SURF = "crates/patronus-cli/tests/golden/cli-surface.txt"
NEW_CMD = "=== patronus zzz hidden=false aliases=[]\nDo the new thing\n\nUsage: patronus zzz\n\n"


def main():
    failures = []

    def case(name, root, want_red, args=(), contains=""):
        r = run(root, *args)
        red = r.returncode != 0
        ok = red == want_red and (contains in r.stderr + r.stdout)
        print(("ok   " if ok else "FAIL ") + name + ("" if ok else f"\n  rc={r.returncode}\n{r.stdout}{r.stderr}"))
        if not ok:
            failures.append(name)
        return r

    with tempfile.TemporaryDirectory() as t:
        t = Path(t)
        base = t / "base"
        base.mkdir()
        tree(base)
        r = run(base)
        if r.returncode:
            print("the unchanged tree is not green:\n", r.stdout, r.stderr)
            return 1
        # the cases judge the ratchet against the numbers of THIS tree, not the repo's ceiling (slices that lower it land apart)
        run(base, "--ratchet")

        def fresh(name):
            d = t / name
            shutil.copytree(base, d)
            return d

        d = fresh("1")
        edit(d, ROUTES, lambda s: s.replace("/api/ap/uplink\tGET\n", "/api/ap/uplink\tGET\n/api/zzz/new\tGET\n"))
        case("1 a route without a file is red", d, True, contains="get-api-zzz-new")

        d = fresh("2")
        edit(d, SURF, lambda s: s + NEW_CMD)
        case("2 a command without a file is red", d, True, contains="cmd-zzz")

        d = fresh("3")
        # the page of an API-only route starts to call it
        (d / "crates/patronus-web/ui2/js/zzz.js").write_text("P.api.json('/api/system/reboot', {method: 'POST'});\n")
        case("3 a page that starts to use a route alone is red", d, True, contains="post-api-system-reboot")

        d = fresh("4")
        edit(d, SURF, lambda s: s.replace("=== patronus config export hidden=false", "=== patronus config exportx hidden=false"))
        case("4 a command removed or renamed that a file names is red", d, True, contains="config export")

        # 4b the page builds one URL for two routes: prefix + name + (cond ? '/off' : '/on')
        d = fresh("4b")
        edit(d, ROUTES, lambda s: s.replace("/api/ap/uplink\tGET\n", "/api/ap/uplink\tGET\n/api/zzz/:name/off\tPOST\n/api/zzz/:name/on\tPOST\n"))
        (d / "crates/patronus-web/ui2/js/zzz.js").write_text(
            "N.save('x', '/api/zzz/' + encodeURIComponent(n) + (up ? '/off' : '/on'), 'POST', {});\n")
        w = run(d, "--write", "--open", "post-api-zzz-by-on=P2", "--open", "post-api-zzz-by-off=P2")
        ok = all('status = "page-only"' in (d / f"surface/post-api-zzz-by-{x}.toml").read_text() for x in ("on", "off")) if w.returncode == 0 else False
        print(("ok   " if ok else "FAIL ") + "4b the page's (cond ? '/off' : '/on') URL is read as both routes\n" + ("" if ok else w.stdout + w.stderr))
        if not ok:
            failures.append("4b")

        d = fresh("5")
        edit(d, ROUTES, lambda s: s.replace("/api/ap/uplink\tGET\n", "/api/ap/uplink\tGET\n/api/zzz/new\tGET\n"))
        (d / "crates/patronus-web/ui2/js/zzz.js").write_text("P.api.json('/api/zzz/new');\n")
        w = run(d, "--write")
        print(("ok   " if w.returncode and "new gaps" in w.stderr else "FAIL ") + "5a --write refuses a new gap without a priority")
        if not (w.returncode and "new gaps" in w.stderr):
            failures.append("5a")
        w = run(d, "--write", "--open", "get-api-zzz-new=P2")
        case("5b with a priority the gap is written, then the ratchet is red", d, True, contains="more than the")

        d = fresh("6")
        f = next(p for p in (d / "surface").glob("*.toml") if 'status = "none-needed"' in p.read_text())
        f.write_text(f.read_text().replace('review_by = "2027-06-30"', 'review_by = "2026-01-01"'))
        case("6 an exception past its review date is red", d, True, contains="has passed")

        d = fresh("7")
        edit(d, ROUTES, lambda s: s.replace("/api/ap/uplink\tGET\n", "/api/ap/uplink\tGET\n/api/zzz/new\tGET\n"))
        (d / "crates/patronus-web/ui2/js/zzz.js").write_text("P.api.json('/api/zzz/new');\n")
        edit(d, SURF, lambda s: s + NEW_CMD)
        f = d / "surface/get-api-zzz-new.toml"
        f.write_text('feature = "get-api-zzz-new"\ncommand = ["zzz"]\n')
        w = run(d, "--write")  # the link is kept, the rest is generated
        case("7 both sides added together and linked is green", d, False)
        st = (d / "surface/get-api-zzz-new.toml").read_text()
        ok = 'status = "both"' in st and "priority" not in st
        print(("ok   " if ok else "FAIL ") + "7b the file says both")
        if not ok:
            failures.append("7b")

        # 8 two branches, one feature each, merge cleanly
        g = t / "git"
        shutil.copytree(base, g)
        sh = lambda *a: subprocess.run(a, cwd=g, check=True, capture_output=True, text=True)
        sh("git", "init", "-q", "-b", "main")
        sh("git", "config", "user.email", "t@example.org")
        sh("git", "config", "user.name", "t")
        sh("git", "add", "-A")
        sh("git", "commit", "-qm", "base")
        sh("git", "checkout", "-qb", "one")
        edit(g, ROUTES, lambda s: s.replace("/api/ap/uplink\tGET\n", "/api/ap/uplink\tGET\n/api/zzz/one\tGET\n"))
        run(g, "--write")
        sh("git", "add", "-A")
        sh("git", "commit", "-qm", "one")
        sh("git", "checkout", "-q", "main")
        sh("git", "checkout", "-qb", "two")
        edit(g, ROUTES, lambda s: s.replace("/api/vpn\tGET\n", "/api/vpn\tGET\n/api/zzz/two\tGET\n"))
        run(g, "--write")
        sh("git", "add", "-A")
        sh("git", "commit", "-qm", "two")
        m = subprocess.run(["git", "merge", "-q", "--no-edit", "one"], cwd=g, capture_output=True, text=True)
        merged = m.returncode == 0
        print(("ok   " if merged else "FAIL ") + "8a two branches adding one feature each merge without a conflict\n" + ("" if merged else m.stdout + m.stderr))
        if not merged:
            failures.append("8a")
        else:
            r = run(g)
            ok = r.returncode == 0
            print(("ok   " if ok else "FAIL ") + "8b the merged tree is green (no shared count file to fix)\n" + ("" if ok else r.stdout + r.stderr))
            if not ok:
                failures.append("8b")

        # 8c two slices in different areas each lower their own ceiling: no conflict, and green
        ceil = sorted((g / "surface/ratchet").iterdir())
        a1, a2 = ceil[0].name, ceil[-1].name
        sh("git", "checkout", "-q", "main")
        sh("git", "checkout", "-qb", "three")
        (g / "surface/ratchet" / a1).write_text("P3 = 99\n")
        sh("git", "commit", "-qam", "three")
        sh("git", "checkout", "-q", "main")
        sh("git", "checkout", "-qb", "four")
        (g / "surface/ratchet" / a2).write_text("P3 = 99\n")
        sh("git", "commit", "-qam", "four")
        m = subprocess.run(["git", "merge", "-q", "--no-edit", "three"], cwd=g, capture_output=True, text=True)
        print(("ok   " if m.returncode == 0 else "FAIL ") + "8c two slices in different areas merge without a conflict\n" + ("" if m.returncode == 0 else m.stdout + m.stderr))
        if m.returncode:
            failures.append("8c")
        else:
            r = run(g)
            ok = r.returncode != 0 and "add up to" in r.stderr
            print(("ok   " if ok else "FAIL ") + "8d area ceilings above the total in surface/RATCHET are red\n" + ("" if ok else r.stdout + r.stderr))
            if not ok:
                failures.append("8d")

        # 9..11 the defaults of the page forms are compared with the defaults of the commands
        d = fresh("9")
        edit(d, "crates/patronus-web/templates/firewall.html", lambda s: s.replace('<option value="input" selected>', '<option value="input">', 1).replace('<option value="forward">', '<option value="forward" selected>', 1))
        case("9 a form default that differs from the command's is red", d, True, contains="--chain")

        d = fresh("10")
        edit(d, SURF, lambda s: s.replace("(output)\n          \n          [default: input]", "(output)\n          \n          [default: forward]", 1))
        case("10 a command default changed alone is red", d, True, contains="--chain")

        d = fresh("11")
        edit(d, "crates/patronus-web/templates/firewall.html", lambda s: s.replace('<select name="chain" onchange', '<select name="chain" data-x="1" onchange', 1))
        case("11a a form edit that keeps the defaults stays green", d, False)
        f = d / "surface/DEFAULTS"
        f.write_text("\n".join(l for l in f.read_text().splitlines() if "--chain" not in l) + "\n")
        case("11b a default missing from the list surface/DEFAULTS is a note, not red (branches that add defaults merge green)", d, False)

    print("FAILED: " + ", ".join(failures) if failures else "all cases behave")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
