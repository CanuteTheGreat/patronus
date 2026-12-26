#!/usr/bin/env python3
"""Every ebuild of the Patronus overlay must be installable with the image's OWN USE flags, on every update track.

Why (run 61729, 2026-12-26): Portage chose the plain release ebuild patronus-0.2.0 for an update and died on its REQUIRED_USE
(`vpn? ( || ( wireguard openvpn ipsec ) )`, while the default USE had `vpn` and none of the three providers). Nothing in CI evaluated
a REQUIRED_USE, so the trap sat in the overlay unnoticed. This check is cheap (stdlib only, no Portage, no network, ~0.1 s):

  * USE of an ebuild = its IUSE defaults (`+flag`) plus what the image adds (USE= in gentoo/live-iso/*/portage/make.conf and
    package.use lines for net-firewall/patronus; `-flag` removes);
  * the REQUIRED_USE of every ebuild (|| ( ) ^^ ( ) ?? ( ) flag? ( ) !flag? ( ) !flag) is evaluated against that USE;
  * for each track (stable, testing, daily; the same rule as crates/patronus-network/src/update_channel.rs: stable offers releases,
    testing adds release candidates, daily adds the published `_p<stamp>` builds) every ebuild the track can select must hold,
    and a track must offer at least one ebuild.

Usage: ci/check-overlay-resolves.py [DIR ...]   DIR = repository root (default) or an overlay checkout (the published
patronus-overlay); it looks at net-firewall/patronus/*.ebuild under DIR/gentoo/ or DIR/. The image template
(gentoo/live-iso/project/image/patronus-image.ebuild, the source of every published `_p<stamp>` ebuild) is always checked
as a stand-in for a daily build. Exit 1 and a line per failure otherwise.
"""
import os
import re
import sys

PKG = "net-firewall/patronus"
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def assigned(text, var):
    """All `VAR="..."` / `VAR+="..."` string values of an ebuild, joined (comment lines removed first)."""
    text = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
    return " ".join(m.group(2) for m in re.finditer(r'^[ \t]*%s(\+?)="([^"]*)"' % var, text, re.M))


def iuse_defaults(iuse):
    flags, on = [], set()
    for f in iuse.split():
        name = f.lstrip("+-")
        flags.append(name)
        if f.startswith("+"):
            on.add(name)
    return flags, on


def image_use(root):
    """What the image adds for this package: USE= words of its make.conf files, then package.use lines naming the package."""
    on, off = set(), set()

    def take(words):
        for w in words:
            if w.startswith("-"):
                off.add(w[1:]); on.discard(w[1:])
            elif w and not w.endswith(":") and "_" not in w.split("=")[0]:
                on.add(w); off.discard(w)

    for base, _, files in os.walk(os.path.join(root, "gentoo/live-iso")):
        for f in files:
            p = os.path.join(base, f)
            if f.endswith("make.conf") and "/portage" in base + "/" or f.endswith(".make.conf"):
                txt = open(p, errors="replace").read()
                for m in re.finditer(r'^USE="([^"]*)"', txt, re.M):
                    take(m.group(1).split())
            if "package.use" in base:
                for line in open(p, errors="replace"):
                    t = line.split("#")[0].split()
                    if t and t[0].lstrip("<>=~!").startswith(PKG):
                        take(t[1:])
    return on, off


def tokenize(s):
    return re.findall(r"\|\||\^\^|\?\?|\(|\)|[^\s()]+", s)


def parse(tokens):
    """-> list of nodes; node = ('flag', name, negated) | ('cond', name, negated, [nodes]) | (op, [nodes]) with op in || ^^ ??"""
    pos = 0

    def group():
        nonlocal pos
        out = []
        while pos < len(tokens) and tokens[pos] != ")":
            t = tokens[pos]
            pos += 1
            if t in ("||", "^^", "??"):
                assert tokens[pos] == "(", "operator %s needs a group" % t
                pos += 1
                kids = group()
                pos += 1
                out.append((t, kids))
            elif t.endswith("?"):
                neg = t.startswith("!")
                assert tokens[pos] == "(", "conditional %s needs a group" % t
                pos += 1
                kids = group()
                pos += 1
                out.append(("cond", t.lstrip("!")[:-1], neg, kids))
            else:
                out.append(("flag", t.lstrip("!"), t.startswith("!")))
        return out

    nodes = group()
    assert pos == len(tokens), "unbalanced parentheses in REQUIRED_USE"
    return nodes


def holds(nodes, use):
    """(ok, unmet descriptions) for a list of nodes that must ALL hold."""
    bad = []
    for n in nodes:
        k = n[0]
        if k == "flag":
            if (n[1] in use) == n[2]:
                bad.append(("!" if n[2] else "") + n[1])
        elif k == "cond":
            if (n[1] in use) != n[2]:  # condition active
                ok, sub = holds(n[3], use)
                if not ok:
                    bad.append("%s%s? ( %s )" % ("!" if n[2] else "", n[1], " ".join(sub)))
        else:
            hits = sum(1 for c in n[1] if holds([c], use)[0])
            want = {"||": hits >= 1, "^^": hits == 1, "??": hits <= 1}[k]
            if not want:
                bad.append("%s ( %s ) (%d of its members hold)" % (k, " ".join(describe(c) for c in n[1]), hits))
    return (not bad), bad


def describe(n):
    if n[0] == "flag":
        return ("!" if n[2] else "") + n[1]
    if n[0] == "cond":
        return "%s%s? ( ... )" % ("!" if n[2] else "", n[1])
    return n[0] + " ( ... )"


def track_of(ver):
    if ver == "9999":
        return "live"
    if re.search(r"_p\d{8,}", ver):
        return "daily"
    if re.search(r"_(alpha|beta|pre|rc)", ver):
        return "testing"
    return "stable"


# what a track can select, cumulative: stable = releases; testing = + release candidates; daily = + published builds
OFFERS = {"stable": {"stable"}, "testing": {"stable", "testing"}, "daily": {"stable", "testing", "daily"}}


def check_ebuild(path, ver, extra_on, extra_off):
    txt = open(path, errors="replace").read()
    flags, on = iuse_defaults(assigned(txt, "IUSE"))
    on = (on | extra_on) - extra_off
    # only flags the ebuild declares exist; USE the image sets for an undeclared flag does not matter
    on = {f for f in on if f in flags}
    req = assigned(txt, "REQUIRED_USE")
    if not req.strip():
        return []
    ok, bad = holds(parse(tokenize(req)), on)
    return [] if ok else bad


def ebuilds_of(base):
    for cand in (os.path.join(base, "gentoo", PKG), os.path.join(base, PKG)):
        if os.path.isdir(cand):
            return [
                (re.sub(r"^patronus-|\.ebuild$", "", f), os.path.join(cand, f))
                for f in sorted(os.listdir(cand))
                if f.startswith("patronus-") and f.endswith(".ebuild")
            ]
    return []


def main(argv):
    bases = argv or [ROOT]
    on, off = image_use(ROOT)
    failures = 0
    for base in bases:
        found = ebuilds_of(base)
        if not found:
            print("::error::no %s ebuilds under %s" % (PKG, base))
            failures += 1
            continue
        # the template stands in for every published daily build (payload-publish.sh only fills in two checksum lines)
        tpl = os.path.join(ROOT, "gentoo/live-iso/project/image/patronus-image.ebuild")
        if os.path.exists(tpl):
            found = found + [("0.0.0_p202601010000 (image template)", tpl)]
        bad_by_ver = {}
        for ver, path in found:
            v = ver.split()[0]
            bad = check_ebuild(path, v, on, off)
            if bad:
                bad_by_ver[ver] = bad
                print("::error file=%s::%s of %s does not resolve with the image's USE: unmet %s"
                      % (os.path.relpath(path, ROOT) if path.startswith(ROOT) else path, ver, base, "; ".join(bad)))
                failures += 1
        for track, offered in OFFERS.items():
            cands = [(v, p) for v, p in found if track_of(v.split()[0]) in offered]
            good = [v for v, _ in cands if v not in bad_by_ver]
            if not cands:
                print("::error::track %s offers no ebuild in %s" % (track, base)); failures += 1
            elif not good:
                print("::error::track %s: every ebuild it can select is unresolvable (%s)" % (track, ", ".join(v for v, _ in cands)))
                failures += 1
        print("%s: %d ebuilds checked on 3 tracks, image USE adds %s" % (base, len(found), sorted(on) or "nothing"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
