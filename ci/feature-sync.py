#!/usr/bin/env python3
"""Web page and command line stay in step (ctg-infrastructure docs/cli-web-parity.md, docs/FEATURE-SYNC.md).

Reads only committed files, no build, no network, a few seconds:
  crates/patronus-web/tests/golden/route-table.txt   every route of the router (pinned by route_table_is_unchanged)
  crates/patronus-web/tests/golden/route-areas.txt   the privilege (RBAC area) of each route (pinned by route_areas_are_unchanged)
  crates/patronus-cli/tests/golden/cli-surface.txt   every command with its help (pinned by cli_surface_is_unchanged)
  crates/patronus-network/src/svc.rs and friends     the slugs behind /api/svc/:slug (each one is a feature of its own)
  the page sources (templates, ui2/js, static, ui-kit) which /api paths they call
and writes/judges surface/*.toml, one file per feature (rules and fields: ci/parity/core.py).

  ci/feature-sync.py               judge (red when one side changed alone)         -> exit 1
  ci/feature-sync.py --write       regenerate the files; a new gap needs --open FEATURE=P1|P2|P3 (or @file)
  ci/feature-sync.py --ratchet     lower surface/RATCHET to the current counts
  ci/feature-sync.py --gaps        list the open gaps by priority

The link route -> command is a human decision kept in the file (`command = [...]`); the check proves that every
command named exists, that every command is in some file, and that nothing changed on one side only.
"""
import argparse
import collections
import datetime
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "parity"))
import core  # noqa: E402

# FEATURE_SYNC_ROOT: a copy of the tree (ci/test-feature-sync.py runs the check on changed copies)
ROOT = Path(os.environ.get("FEATURE_SYNC_ROOT") or Path(__file__).resolve().parent.parent)
SURFACE = ROOT / "surface"
WEB = ROOT / "crates/patronus-web"
ROUTES = WEB / "tests/golden/route-table.txt"
AREAS = WEB / "tests/golden/route-areas.txt"
CLI_SURFACE = ROOT / "crates/patronus-cli/tests/golden/cli-surface.txt"
PAGE_DIRS = ("templates", "ui2/js", "static", "ui-kit")
SVC_ROUTE = re.compile(r"^/api/svc/:slug(/.*)?$")
SVC_SPECIFIC = re.compile(r"^/api/svc/(ids|openvpn)/")


def norm(path):
    path = path.split("?")[0].rstrip("/") or "/"
    return re.sub(r":[\w*-]+", ":", path)


# ---------------------------------------------------------------- the code's facts

def routes(root=ROOT):
    """[(path, [methods])] of the /api routes of the router."""
    out, section = [], None
    for line in (root / ROUTES.relative_to(ROOT)).read_text().splitlines():
        if line.startswith("#"):
            section = line[2:].strip()
        elif section == "routes" and line.startswith("/api"):
            path, _, methods = line.partition("\t")
            out.append((path, methods.split(",")))
    return out


def areas(root=ROOT):
    f = root / AREAS.relative_to(ROOT)
    if not f.exists():
        return {}
    return dict(l.split("\t") for l in f.read_text().splitlines() if "\t" in l)


def commands(root=ROOT):
    """{path: text} of the leaf commands (no `help` pseudo-commands) and the set of hidden ones."""
    lines = (root / CLI_SURFACE.relative_to(ROOT)).read_text().splitlines()
    found, hidden = {}, set()
    for i, l in enumerate(lines):
        if l.startswith("=== patronus"):
            head = l[len("=== patronus"):].split(" hidden=")[0].strip()
            if head and "help" not in head.split():
                found[head] = lines[i + 1].strip()
                if " hidden=true" in l:
                    hidden.add(head)
    leaves = {p: t for p, t in found.items() if not any(q.startswith(p + " ") for q in found)}
    # an old name (`ha-sync status`) is the same feature as its new name (`ha sync status`): one feature, not two
    old_names = alias_pairs(root)
    leaves = {p: t for p, t in leaves.items() if canonical(p, old_names) == p}
    return leaves, hidden & leaves.keys()


def alias_pairs(root=ROOT):
    """[(old prefix, new prefix)] kept by crates/patronus-cli/tests/truthful.rs (one list for both checks)."""
    text = (root / "crates/patronus-cli/tests/truthful.rs").read_text()
    body = re.search(r"fn canonical\(.*?\n\}\n", text, re.S)[0]
    return re.findall(r'\("([^"]+)",\s*"([^"]+)"\)', body)


def canonical(path, pairs):
    for old, new in pairs:
        if path.startswith(old):
            return new + path[len(old):]
    return path


def area_of(area, path):
    """The RBAC area of a route; "-" in the golden file means no group restriction."""
    return "" if area.get(path, "-") == "-" else area[path]


def svc_slugs(root=ROOT):
    slugs = set()
    for f in (root / "crates").glob("*/src/**/*.rs"):
        if "tests" in f.parts:
            continue
        slugs.update(re.findall(r'\bslug:\s*"([a-z0-9-]+)"', f.read_text()))
    return sorted(slugs)


_CONCAT = re.compile(r"""['"`]\s*\+\s*(?:[^'"`+;,()\]]|\([^()]*\)){1,80}?\s*\+\s*['"`]""")
_TAIL = re.compile(r"""(/[a-z][^'"`\s]*/)['"`]\s*\+\s*[A-Za-z_$][\w$.\[\]]*(?:\([^()]*\))?""")
# prefix + name + (cond ? '/a' : '/b'): two paths, one call (the switch on/off button)
_EITHER = re.compile(
    r"""(['"`])(/api/[^'"`\s<>]*/)\1\s*\+\s*(?:[^'"`+;,()\]]|\([^()]*\)){1,80}?\s*\+\s*\(\s*[^?()]{1,60}\?\s*(['"`])(/[\w-]+)\3\s*:\s*(['"`])(/[\w-]+)\5\s*\)"""
)
# a route whose answer the page reads as one key of another route's answer: {route: (route the page calls, key)}
BUNDLED = {"/api/interfaces/nic-identity": ("/api/interfaces", "nic_identity")}
# a page that picks the middle of the path from a variable (`'/api/interfaces/' + seg + '/' + name`): the routes it can
# reach, each one counted when the page names that segment in quotes ({normalized call: segments})
VARIABLE_SEGMENT = {"/api/interfaces/:/:": ("/api/interfaces/{}/:", ["vlans", "bonds", "bridges", "pppoe", "overlays"])}
_LIT = re.compile(r"""['"`](/api/[^'"`\s<>]*)""")
# the page helpers put /api in front themselves: FW.get('/firewall/rules'), api('PUT', '/firewall/rules/' + id), path: '/x'
_REL = re.compile(r"""(?:\b[\w.]*(?:api|del|save|json|fetch|get|post|put|many|req|send|call|query)\w*\s*\([^()\n]{0,40}?|\b(?:path|url)\s*:\s*)[\'"`](/[a-z][\w/.:{}-]*)""", re.I)


_VERB = re.compile(r"""['"`](GET|POST|PUT|PATCH|DELETE)['"`]|\bmethod\s*:\s*['"`](\w+)['"`]|\b(del|delete|post|put|patch)\w*\s*\(""", re.I)


def verbs_near(text, start, end):
    """The HTTP methods a page names next to a path literal: ('PUT', ...). Empty when it names none (a plain GET)."""
    found = set()
    for m in _VERB.finditer(text[max(0, start - 90): end + 160]):
        v = (m[1] or m[2] or m[3] or "").upper()
        found.add({"DEL": "DELETE"}.get(v, v))
    return found & {"GET", "POST", "PUT", "PATCH", "DELETE"}


def page_calls(root=ROOT):
    """{normalized path: {page file: methods it names near the path (empty = not named, a GET)}}."""
    calls = collections.defaultdict(lambda: collections.defaultdict(set))
    base = root / WEB.relative_to(ROOT)
    for d in PAGE_DIRS:
        for f in sorted((base / d).rglob("*")):
            if not f.is_file() or f.suffix not in (".html", ".js"):
                continue
            text = f.read_text(errors="replace")
            text = re.sub(r"\{\{[^}]*\}\}|\$\{[^}]*\}", ":", text)
            text = _EITHER.sub(lambda m: f"'{m[2]}:{m[4]}' '{m[2]}:{m[6]}'", text)
            text = _CONCAT.sub(":", text)
            text = _TAIL.sub(lambda m: m[1] + ":'", text)
            found = [(m[1], m.start(), m.end()) for m in _LIT.finditer(text)]
            found += [("/api" + r[1], r.start(1), r.end(1)) for r in _REL.finditer(text)]
            for p, start, end in found:
                calls[norm(p.rstrip("/"))][str(f.relative_to(base))] |= verbs_near(text, start, end)
            for call, (shape, segs) in VARIABLE_SEGMENT.items():
                for seg in segs:
                    if call in calls and str(f.relative_to(base)) in calls[call] and re.search(r"['\"`]" + seg + r"['\"`]", text):
                        calls[shape.format(seg)][str(f.relative_to(base))] |= calls[call][str(f.relative_to(base))]
            for route, (parent, key) in BUNDLED.items():
                if str(f.relative_to(base)) in calls.get(parent, {}) and re.search(r"\b" + key + r"\b", text):
                    calls[route][str(f.relative_to(base))] |= set()
    return calls


def pages_for(calls, path, method, methods):
    """Page files that use `method` of `path`. A page that mentions the path reads it (GET); another method counts
    only where the page names it next to the path (`method: 'PUT'`, `del(...)`); a path with no GET and no named
    method is taken as used by every method (the page names it in a way the scan cannot read)."""
    out = set()
    for page, named in calls.get(norm(path), {}).items():
        if method == "GET" or method in named or (not named and "GET" not in methods):
            out.add(page)
    return sorted(out)


def feature_name(method, path):
    return method.lower() + "-" + core.slug(norm(path).replace(":", "by"))


def generate(root=ROOT, old=None):
    """{feature: generated fields}. `old` is the saved files (the human-made links route -> command)."""
    old = old or {}
    leaves, _ = commands(root)
    area = areas(root)
    calls = page_calls(root)
    slugs = svc_slugs(root)
    feats = {}

    def link(name):
        return list(old.get(name, {}).get("command", []))

    generic = []
    for path, methods in routes(root):
        if SVC_ROUTE.match(path):
            generic.append((path, methods))
            continue
        for m in methods:
            name = feature_name(m, path)
            api = f"{m} {path}"
            if name in feats:  # `:id` and `:name` spelled routes that collapse to one name
                feats[name]["api"].append(api)
                continue
            cmds = link(name)
            feats[name] = dict(
                text=leaves.get(cmds[0], "") if cmds else "",
                api=[api],
                page=pages_for(calls, path, m, methods),
                command=cmds,
                privilege=area_of(area, path),
            )
    # /api/svc/:slug is one route for many features: one feature per slug
    gpages = sorted({pg for p, ms in generic for m in ms for pg in pages_for(calls, p, m, ms)})
    for slug_ in slugs:
        name = "svc-" + slug_
        cmds = link(name)
        feats[name] = dict(
            text=leaves.get(cmds[0], "") if cmds else "",
            api=[f"{m} {p.replace(':slug', slug_)}" for p, ms in generic for m in ms],
            page=gpages,
            command=cmds,
            privilege=area_of(area, "/api/svc/:slug"),
        )
    linked = {c for f in feats.values() for c in f["command"]}
    for cmd, text in sorted(leaves.items()):
        if cmd not in linked:
            feats["cmd-" + core.slug(cmd)] = dict(text=text, api=[], page=[], command=[cmd], privilege="")
    return feats, leaves


def broken_links(feats, leaves):
    return [
        f"{n}: links to the command {c!r}, which does not exist (rename it in surface/{n}.toml)"
        for n, f in sorted(feats.items())
        for c in f["command"]
        if c not in leaves
    ]


# ---------------------------------------------------------------- files

def write_files(feats, saved, opened, today):
    SURFACE.mkdir(exist_ok=True)
    keep = set()
    unreviewed = []
    for name, f in feats.items():
        old = saved.get(name, {})
        row = core.expected(f, old)
        row["feature"] = name
        if core.gap(row) and not row.get("priority"):
            if name in opened:
                row["priority"] = opened[name]
            else:
                unreviewed.append(f"{name}  [{row['status']}]  {' '.join(f['api'][:1] or f['command'])}")
                continue
        (SURFACE / f"{name}.toml").write_text(core.dump(row))
        keep.add(name)
    for file in SURFACE.glob("*.toml"):
        if file.stem not in keep and file.stem not in {u.split()[0] for u in unreviewed}:
            file.unlink()
    return unreviewed


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--ratchet", action="store_true")
    ap.add_argument("--gaps", action="store_true")
    ap.add_argument("--open", action="append", default=[], metavar="FEATURE=P1|P2|P3")
    args = ap.parse_args(argv)
    saved = core.read_all(SURFACE) if SURFACE.exists() else {}
    feats, leaves = generate(old=saved)
    today = datetime.date.today()
    if args.write:
        lines = []
        for x in args.open:
            lines += Path(x[1:]).read_text().splitlines() if x.startswith("@") else [x]
        opened = dict(l.rsplit("=", 1) for l in lines if "=" in l)
        bad = [k for k, v in opened.items() if v.strip() not in core.PRIORITIES]
        if bad:
            sys.exit("priority must be P1, P2 or P3: " + ", ".join(bad))
        opened = {k.strip(): v.strip() for k, v in opened.items()}
        errs = broken_links(feats, leaves)
        if errs:
            sys.exit("\n".join(errs))
        unreviewed = write_files(feats, saved, opened, today)
        if unreviewed:
            sys.exit(
                "new gaps: give the other side too, or --open FEATURE=P1|P2|P3 after looking at it, or make the "
                "file none-needed with a reason and review_by:\n  " + "\n  ".join(unreviewed)
            )
        print(f"surface/: {len(feats)} features written")
        return 0
    c = core.counts(saved)
    if args.gaps:
        for p in core.PRIORITIES:
            for n, r in sorted(saved.items()):
                if core.gap(r) and r.get("priority") == p:
                    print(p, r["status"], n, (r["api"] or r["command"] or [""])[0])
        print(c)
        return 0
    if args.ratchet:
        core.write_ratchet(SURFACE / "RATCHET", c)
        return 0
    errors = broken_links(feats, leaves) + core.judge(feats, saved, today)
    ceiling = core.read_ratchet(SURFACE / "RATCHET") if (SURFACE / "RATCHET").exists() else {}
    r_err, lower = core.judge_ratchet(c, ceiling)
    errors += r_err
    n_api = sum(1 for r in saved.values() if r["api"])
    print(
        f"{len(saved)} features ({n_api} routes, {len(leaves)} commands): "
        + ", ".join(f"{s} {sum(1 for r in saved.values() if r['status'] == s)}" for s in core.STATUSES)
        + f"; open gaps P1 {c['P1']} P2 {c['P2']} P3 {c['P3']}"
    )
    if lower and not errors:
        print("note: fewer open gaps than surface/RATCHET allows, lower it: ci/feature-sync.py --ratchet")
    for e in errors[:60]:
        print(e, file=sys.stderr)
    if len(errors) > 60:
        print(f"... and {len(errors) - 60} more", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
