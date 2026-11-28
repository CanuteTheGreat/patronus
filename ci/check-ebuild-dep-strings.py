#!/usr/bin/env python3
"""Fail on a '#' comment inside an ebuild's quoted metadata strings.

Bash keeps a '#' inside a double-quoted string, so a "comment" written inside
RDEPEND="..." (or DEPEND/BDEPEND/PDEPEND/IDEPEND/IUSE/REQUIRED_USE) becomes part
of the value. Portage then masks the ebuild as invalid ("Invalid atom (#)") and,
when a lower version exists, silently picks that one instead: the Gentoo Docker
Build once compiled the tree with patronus-0.2.0's feature list because the
9999 ebuild had a comment line inside RDEPEND. Comments belong outside the
quotes.

Usage: check-ebuild-dep-strings.py [EBUILD...]   (default: every ebuild under gentoo/)
       check-ebuild-dep-strings.py --self-test
"""
import pathlib
import re
import sys

VARS = ("DEPEND", "RDEPEND", "BDEPEND", "PDEPEND", "IDEPEND", "IUSE", "REQUIRED_USE")
START = re.compile(r'^\s*(?:export\s+)?(%s)\+?="(.*)$' % "|".join(VARS))


def problems(text, name="<text>"):
    out = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        m = START.match(lines[i])
        if not m:
            i += 1
            continue
        var, rest = m.group(1), m.group(2)

        body = [(i, rest)]
        closed = '"' in rest
        while not closed and i + 1 < len(lines):
            i += 1
            body.append((i, lines[i]))
            closed = '"' in lines[i]
        for n, line in body:
            seg = line.split('"', 1)[0]
            if re.search(r'(^|\s)#', seg):
                out.append(f"{name}:{n + 1}: '#' inside {var}=\"...\" is part of the value, not a comment "
                           "(Portage masks the ebuild: Invalid atom (#)); move the comment above the variable")
        i += 1
    return out


def self_test():
    bad = 'RDEPEND="\n\tfoo? ( a/b )\n\t# a note\n\tc/d\n"\n'
    good = '# a note\nRDEPEND="\n\tfoo? ( a/b )\n\tc/d\n"\nIUSE="+x y"\n'
    one_line_bad = 'IUSE="+x # y"\n'
    assert len(problems(bad)) == 1, problems(bad)
    assert problems(good) == [], problems(good)
    assert len(problems(one_line_bad)) == 1
    print("self-test ok")
    return 0


def main(argv):
    if argv[1:] == ["--self-test"]:
        return self_test()
    root = pathlib.Path(__file__).resolve().parent.parent
    files = [pathlib.Path(a) for a in argv[1:]] or sorted((root / "gentoo").rglob("*.ebuild"))
    errs = []
    for f in files:
        errs += problems(f.read_text(errors="replace"), str(f))
    for e in errs:
        print(e)
    if errs:
        return 1
    print(f"ok: {len(files)} ebuilds, no '#' inside dependency/USE strings")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
