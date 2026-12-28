#!/usr/bin/env python3
"""The ONE reader of the Patronus workspace version for everything that makes a Portage name out of it (2026-12-28).

Horcrux wrote its workspace version `0.2.0-dev` into `horcrux-guest-tools-iso-0.2.0-dev_p....ebuild`; Portage answers "Invalid ebuild name" on
every machine and ignores the file. Patronus is at `0.2.0` today, but its image ebuild, payload ebuild and overlay aliases are all named
`patronus-<X.Y.Z>_p<stamp>.ebuild`, and its alias/prune scripts only know that form. So this helper hands out `X.Y.Z` for a release version and
REFUSES (exit 64, with the reason) any other version, instead of letting a script glue `-dev` or `-rc1` into a name. Moving Patronus to a `-dev`
line means teaching ci/overlay-aliases.py, ci/overlay-aliases-index.sh and ci/payload-publish.sh the `_pre` form first (Horcrux: ci/relkit.py).

  portage-version.py cargo-version        the workspace version of Cargo.toml (X.Y.Z), refused when it is not a plain release version
  portage-version.py image-pv STAMP       X.Y.Z_p<STAMP>   (STAMP = 8 or 12 digits)
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WS = re.compile(r"\[workspace\.package\][^\[]*?\nversion\s*=\s*\"([^\"]+)\"")


def workspace_version(path=None):
    m = WS.search(open(path or os.path.join(ROOT, "Cargo.toml")).read())
    if not m:
        raise ValueError("no [workspace.package] version in Cargo.toml")
    return m.group(1)


def portage_base(v):
    if not re.fullmatch(r"\d+\.\d+\.\d+", v):
        raise ValueError("workspace version %r is not a plain X.Y.Z: ci/portage-version.py would put it into an ebuild name that Portage refuses "
                         "(\"Invalid ebuild name\", 2026-12-28); teach ci/overlay-aliases.py and ci/payload-publish.sh the _pre form first" % v)
    return v


def image_pv(v, stamp):
    if not re.fullmatch(r"\d{8}|\d{12}", stamp):
        raise ValueError("stamp must be YYYYMMDD or YYYYMMDDHHMM: %r" % stamp)
    return "%s_p%s" % (portage_base(v), stamp)


if __name__ == "__main__":
    try:
        if sys.argv[1:2] == ["cargo-version"]:
            print(portage_base(workspace_version()))
        elif sys.argv[1:2] == ["image-pv"] and len(sys.argv) == 3:
            print(image_pv(workspace_version(), sys.argv[2]))
        else:
            sys.exit(__doc__)
    except ValueError as e:
        print("portage-version: %s" % e, file=sys.stderr)
        sys.exit(64)
