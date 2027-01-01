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
  ci/feature-sync.py --ratchet     lower the ceilings in surface/ratchet/ (one file per area) to the current counts
                                   (+ --total: the tree-wide total in surface/RATCHET too)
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
VARIABLE_SEGMENT = {
    "/api/interfaces/:/:": ("/api/interfaces/{}/:", ["vlans", "bonds", "bridges", "pppoe", "overlays"]),
    # the DNS page puts "hosts/<id>" or "domains/<id>" in the button and calls '/api/dns/' + that
    "/api/dns/:": ("/api/dns/:/:", ["hosts", "domains"]),
}
# a page that adds the name to the path only for a change (`'/x' + (isNew ? '' : '/' + name)` with `method: isNew ? 'POST' : 'PUT'`):
# the item route counts for the changing methods the page names on the collection route
ITEM_OF_COLLECTION = {"/api/firewall/interface-groups": "/api/firewall/interface-groups/:"}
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
                    if call in calls and str(f.relative_to(base)) in calls[call] and re.search(r"['\"`]" + seg + r"['\"`/]", text):
                        calls[shape.format(seg)][str(f.relative_to(base))] |= calls[call][str(f.relative_to(base))]
            for coll, item in ITEM_OF_COLLECTION.items():
                named = calls.get(coll, {}).get(str(f.relative_to(base)), set()) & {"PUT", "PATCH", "DELETE"}
                if named:
                    calls[item][str(f.relative_to(base))] |= named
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


# ---------------------------------------------------------------- defaults: page form against command

DEFAULTS_FILE = SURFACE / "DEFAULTS"
_OPT = re.compile(r"^ {6}(?:-\w, )?--([\w-]+)")
_DEFAULT = re.compile(r"^\[default: ([^\]]*)\]", re.M)
_TAG = re.compile(r"<(input|select|textarea)\b([^>]*)>", re.I)
_ATTR = re.compile(r"""\b([\w:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')""")
_OPTION = re.compile(r"<option\b([^>]*)>", re.I)


def cli_defaults(root=ROOT):
    """{command path: {option name (with _): default}} read from the clap defaults in the pinned help dump
    (`[default: x]` on a line of its own under an option; a "[default: the router]" inside the option's help sentence
    is prose, not a default of the parser, and is not read)."""
    lines = (root / CLI_SURFACE.relative_to(ROOT)).read_text().splitlines()
    out, path, opt, block = {}, None, None, []

    def flush():
        if path is not None and opt:
            m = _DEFAULT.search("\n".join(block))
            if m:
                out[path][opt] = m[1].strip()

    for l in lines:
        if l.startswith("=== patronus"):
            flush()
            head = l[len("=== patronus"):].split(" hidden=")[0].strip()
            path, opt, block = head, None, []
            out.setdefault(path, {})
            continue
        m = _OPT.match(l)
        if m:
            flush()
            opt, block = m[1].replace("-", "_"), []
        elif opt is not None:
            if l.startswith("Usage:") or (l and not l.startswith(" ")):
                flush()
                opt, block = None, []
            else:
                block.append(l.strip())
    flush()
    return out


def _norm_default(v):
    v = v.strip()
    low = v.lower()
    if low in ("true", "on", "yes", "checked"):
        return "true"
    if low in ("false", "off", "no", "unchecked"):
        return "false"
    return v


def page_defaults(root=ROOT):
    """{page file: {field name (with _): set of defaults}} from the forms in the page sources: `value="x"` of an
    input, the `selected` option of a select, `checked` of a checkbox. A placeholder is a hint, not a default, and
    a field with no value has none. Only literal values count (no template or script expressions)."""
    base = root / WEB.relative_to(ROOT)
    out = {}
    for d in PAGE_DIRS:
        for f in sorted((base / d).rglob("*")):
            if not f.is_file() or f.suffix not in (".html", ".js"):
                continue
            text = f.read_text(errors="replace")
            found = collections.defaultdict(set)
            for m in _TAG.finditer(text):
                tag, attrs = m[1].lower(), m[2]
                a = {k.lower(): (v1 or v2) for k, v1, v2 in _ATTR.findall(attrs)}
                name = a.get("name")
                if not name or "{" in name or "$" in name:
                    continue
                name = name.replace("-", "_")
                kind = a.get("type", "text").lower()
                if tag == "select":
                    end = text.find("</select>", m.end())
                    for o in _OPTION.finditer(text[m.end(): end if end > 0 else m.end() + 4000]):
                        oa = {k.lower(): (v1 or v2) for k, v1, v2 in _ATTR.findall(o[1])}
                        if re.search(r"\bselected\b", o[1]) and "value" in oa and not re.search(r"[{$]", oa["value"]):
                            found[name].add(oa["value"])
                elif kind == "checkbox":
                    if re.search(r"(?<![\w-])checked(?![\w-])", attrs) and "{" not in attrs[attrs.find("checked"):][:12]:
                        found[name].add("true")
                    elif "{" not in attrs:
                        found[name].add("false")
                elif kind in ("radio", "submit", "button", "hidden", "file", "password"):
                    continue
                elif "value" in a and not re.search(r"[{$]", a["value"]) and a["value"] != "":
                    found[name].add(a["value"])
            if found:
                out[str(f.relative_to(base))] = found
    return out


def compare_defaults(feats, root=ROOT):
    """[(feature, command, option, command default, page default, page file)] for every option of a linked command
    whose name is a form field of one of the feature's pages with ONE literal default there, and the same
    option has a default in the command. Fields that appear twice on a page with different defaults are skipped
    (two forms, one name: not comparable)."""
    cli = cli_defaults(root)
    pages = page_defaults(root)
    rows = []
    for name, f in sorted(feats.items()):
        for cmd in f["command"]:
            for opt, cd in sorted(cli.get(cmd, {}).items()):
                for page in f["page"]:
                    pd = pages.get(page, {}).get(opt)
                    if pd and len(pd) == 1:
                        rows.append((name, cmd, "--" + opt.replace("_", "-"), cd, next(iter(pd)), page))
    return rows


def default_errors(rows):
    return [
        f"{name}: `patronus {cmd} {opt}` defaults to {cd!r} but the form on {page} starts with {pd!r}; "
        "decide by what the shared code does and fix the other side"
        for name, cmd, opt, cd, pd, page in rows
        if _norm_default(cd) != _norm_default(pd)
    ]


def defaults_text(rows):
    head = (
        "# Defaults compared by ci/feature-sync.py: the command's clap default (cli-surface.txt) against the value a page form\n"
        "# starts with. Generated by --write; a row whose two defaults differ is an error of the check.\n"
        "# feature\tcommand\toption\tcommand default\tpage default\tpage file\n"
    )
    return head + "".join("\t".join(r) + "\n" for r in rows)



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


# ---------------------------------------------------------------- ratchet per area
# surface/ratchet/<area> holds the most open gaps allowed in that area ("P2 = 3", a missing line is 0), so two slices in
# different areas never touch the same file. surface/RATCHET keeps the total for the whole tree (lowered on purpose
# when a round of work is finished): the counts may not pass it and the area ceilings may not add up to more.
RATCHET_DIR = SURFACE / "ratchet"


def ratchet_area(name):
    """api-firewall-aliases -> firewall-aliases (first two words after the method and api); cmd-x -> cmd-x."""
    w = re.sub(r"^(get|post|put|patch|delete)-", "", name).split("-")
    if w[0] == "api":
        w = w[1:]
    return "-".join(w[:2]) or name


def area_counts(rows):
    out = collections.defaultdict(lambda: {p: 0 for p in core.PRIORITIES})
    for n, r in rows.items():
        if core.gap(r) and r.get("priority") in core.PRIORITIES:
            out[ratchet_area(n)][r["priority"]] += 1
    return out


def read_area_ceilings():
    out = {}
    if RATCHET_DIR.is_dir():
        for f in sorted(RATCHET_DIR.iterdir()):
            out[f.name] = {p: 0 for p in core.PRIORITIES}
            for line in f.read_text().splitlines():
                if line.strip() and not line.startswith("#"):
                    k, _, v = line.partition("=")
                    out[f.name][k.strip()] = int(v)
    return out


def write_area_ceilings(rows):
    RATCHET_DIR.mkdir(exist_ok=True)
    want = {a: c for a, c in area_counts(rows).items() if any(c.values())}
    for f in RATCHET_DIR.iterdir():
        if f.name not in want:
            f.unlink()
    for a, c in want.items():
        (RATCHET_DIR / a).write_text("".join(f"{p} = {c[p]}\n" for p in core.PRIORITIES if c[p]))


def judge_areas(rows, total_cap):
    errors = []
    ceil = read_area_ceilings()
    for a, c in sorted(area_counts(rows).items()):
        for p in core.PRIORITIES:
            allowed = ceil.get(a, {}).get(p, 0)
            if c[p] > allowed:
                errors.append(f"open gaps {p} in {a}: {c[p]} is more than the {allowed} allowed in surface/ratchet/{a}")
    for p in core.PRIORITIES:
        tot = sum(c.get(p, 0) for c in ceil.values())
        if tot > total_cap.get(p, 0):
            errors.append(f"the area ceilings in surface/ratchet/ add up to {tot} {p}, more than the {total_cap.get(p, 0)} allowed in surface/RATCHET")
    return errors


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--ratchet", action="store_true")
    ap.add_argument("--total", action="store_true", help="with --ratchet: also lower the total in surface/RATCHET")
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
        rows = compare_defaults(feats)
        DEFAULTS_FILE.write_text(defaults_text(rows))
        print(f"surface/: {len(feats)} features written, {len(rows)} defaults compared")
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
        write_area_ceilings(saved)
        if args.total:  # only when a round of work is finished: the one line every branch would otherwise fight over
            core.write_ratchet(SURFACE / "RATCHET", c)
        return 0
    errors = broken_links(feats, leaves) + core.judge(feats, saved, today)
    rows = compare_defaults(feats)
    errors += default_errors(rows)
    want = defaults_text(rows)
    defaults_stale = not DEFAULTS_FILE.exists() or DEFAULTS_FILE.read_text() != want  # a note, not an error: two branches that each add a default must merge green
    ceiling = core.read_ratchet(SURFACE / "RATCHET") if (SURFACE / "RATCHET").exists() else {}
    r_err, lower = core.judge_ratchet(c, ceiling)
    errors += r_err
    errors += judge_areas(saved, ceiling)
    n_api = sum(1 for r in saved.values() if r["api"])
    print(
        f"{len(saved)} features ({n_api} routes, {len(leaves)} commands): "
        + ", ".join(f"{s} {sum(1 for r in saved.values() if r['status'] == s)}" for s in core.STATUSES)
        + f"; open gaps P1 {c['P1']} P2 {c['P2']} P3 {c['P3']}"
        + f"; {len(rows)} form defaults compared with the commands"
    )
    if defaults_stale and not errors:
        print("note: surface/DEFAULTS does not list the compared defaults as they are now: ci/feature-sync.py --write (the differences themselves are checked either way)")
    if lower and not errors:
        print("note: fewer open gaps than surface/RATCHET allows, lower it: ci/feature-sync.py --ratchet")
    for e in errors[:60]:
        print(e, file=sys.stderr)
    if len(errors) > 60:
        print(f"... and {len(errors) - 60} more", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
