#!/usr/bin/env python3
"""No user-facing "horcrux" in Patronus: docs/, site/ and the web UI templates must not name the sibling product (the shared installer says
patronus-be / Patronus through its profile, see gentoo/live-iso/common).

Allow-listed (each with its reason, anything else fails):
  * ENGINEERING RECORDS and tooling that are about the sibling project or the shared build itself (design notes, QA ledgers, CI/ISO build
    records, the HA plan that runs on a Horcrux host, the Secure Boot shim review, the site's own consistency checker / shared donation component).
  * the compatibility symlink: `horcrux-be` is the old name of `patronus-be`, kept as a symlink by the image and source ebuilds. It may appear
    only in those ebuilds and in this checker; never in docs/, site/ or templates (also asserted below).
Run: python3 ci/test_no_horcrux_user_facing.py [repo-root]     (also imported by the unit test at the bottom: python3 -m unittest discover -s ci -p test_no_horcrux_user_facing.py)
"""
import fnmatch
import os
import re
import sys
import unittest

ROOT = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 and os.path.isdir(sys.argv[1]) else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCAN = ["docs", "site", "crates/patronus-web/templates", "crates/patronus-web/static", "frontend/src", "README.md", "QUICKSTART.md", "CLI-README.md"]
TEXT_EXT = (".md", ".html", ".htm", ".txt", ".css", ".js", ".json", ".py", ".toml", ".tera", ".svg", ".rs", ".lock", ".yml", ".yaml")

ALLOW = {   # path glob -> reason
    "docs/design/*": "engineering design notes about the shared installer / init parity / sibling-project ideas",
    "docs/qa/*": "QA ledger that cross-references the sibling project's table",
    "docs/HA-HOUSE-ROUTER.md": "operations plan for a Patronus HA pair running as VMs on a Horcrux host",
    "docs/ISO-BUILDS.md": "CI schedule record (nightly chain order of the two products)",
    "docs/HEADLESS.md": "engineering record of what the vendored shared installer contains",
    "docs/THREAT-MODEL.md": "threat model: names the vendored sibling-project script",
    "docs/secure-boot/shim-review.md": "shim-review submission: product names are part of the submission",
    "site/check.py": "site consistency checker (ISO-name test fixture)",
    "site/give.py": "shared donation component, identical in both repos",
    "site/give.css": "shared donation component, identical in both repos",
    "site/give.lock": "hash of the shared donation component, identical in both repos",
    "site/build.py": "build tool comment about the shared donation component",
    "site/claims-reviewed.txt": "internal claim review ledger (job names)",
}
PAT = re.compile(r"horcrux", re.I)


def files():
    for s in SCAN:
        p = os.path.join(ROOT, s)
        if os.path.isfile(p):
            yield s
        for d, _dirs, fs in os.walk(p):
            for f in fs:
                if f.endswith(TEXT_EXT):
                    yield os.path.relpath(os.path.join(d, f), ROOT)


def allowed(rel):
    return any(fnmatch.fnmatch(rel, g) for g in ALLOW)


def violations():
    out = []
    for rel in sorted(set(files())):
        if allowed(rel):
            continue
        with open(os.path.join(ROOT, rel), errors="replace") as f:
            for n, line in enumerate(f, 1):
                if PAT.search(line):
                    out.append(f"{rel}:{n}: {line.strip()[:140]}")
    return out


def compat_symlink_problems():
    """the one place the old name belongs: the ebuilds that create the compatibility symlink"""
    bad = []
    for e in ("gentoo/live-iso/project/image/patronus-image.ebuild", "gentoo/net-firewall/patronus/patronus-9999.ebuild",
              "gentoo/net-firewall/patronus/patronus-0.2.0.ebuild"):
        if "dosym patronus-be /usr/bin/horcrux-be" not in open(os.path.join(ROOT, e)).read():
            bad.append(f"{e}: no `dosym patronus-be /usr/bin/horcrux-be` compatibility symlink")
    if not os.access(os.path.join(ROOT, "gentoo/live-iso/project/be/patronus-be"), os.X_OK):
        bad.append("gentoo/live-iso/project/be/patronus-be missing or not executable")
    return bad


class NoHorcruxUserFacing(unittest.TestCase):
    def test_docs_site_templates_say_patronus(self):
        self.assertEqual(violations(), [])

    def test_old_command_name_only_as_the_compat_symlink(self):
        self.assertEqual(compat_symlink_problems(), [])
        for rel in set(files()):
            with open(os.path.join(ROOT, rel), errors="replace") as f:
                self.assertNotIn("horcrux-be", f.read(), rel)

    def test_allow_list_has_no_dead_entries(self):
        for g in ALLOW:
            self.assertTrue(any(fnmatch.fnmatch(r, g) for r in files()), f"allow-list entry matches nothing: {g}")


if __name__ == "__main__":
    bad = violations() + compat_symlink_problems()
    for b in bad:
        print("::error::[no-horcrux] " + b)
    print("[no-horcrux] ok" if not bad else f"[no-horcrux] {len(bad)} problem(s)")
    sys.exit(1 if bad else 0)
