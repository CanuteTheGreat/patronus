#!/usr/bin/env python3
"""ci/portage-version.py hands out names Portage accepts or refuses, and no script cuts the workspace version itself (Horcrux 2026-12-28:
horcrux-guest-tools-iso-0.2.0-dev_p....ebuild). Run: python3 ci/test-portage-version.py"""
import os
import re
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
import importlib.util  # noqa: E402
spec = importlib.util.spec_from_file_location("portage_version", os.path.join(HERE, "portage-version.py"))
pv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pv)

READ = re.compile(r"workspace\\?\.package|\^version\s*=\s*\\?[\"']|\^version\\s")
CUT = re.compile(r"%-dev\b|s[/|,#]-dev[/|,#]|removesuffix\([\"']-dev|\.replace\([\"']-dev|\$\{[A-Za-z_]+/-dev")
# path -> why it may read the version itself (each only DISPLAYS it or writes it back as the Cargo version, never into a name or a package field)
ALLOWED = {
    "ci/portage-version.py": "the one reader",
    "ci/test-portage-version.py": "this test",
    "Cargo.toml": "the source",
    "ci/buildinfo.sh": "PATRONUS_VERSION= display text of /etc/patronus-release",
    "ci/release.sh": "writes the version it was given into Cargo.toml",
    "ci/third-party-licenses.py": "prints the version in the licence list header",
    "site/build.py": "prints the version on the web page",
    "gentoo/net-firewall/patronus/patronus-9999.ebuild": "PATRONUS_VERSION= display text of the release file",
    ".forgejo/workflows/release.yml": "compares the tag with Cargo.toml (no name is made from it)",
}


class T(unittest.TestCase):
    def test_names(self):
        self.assertEqual(pv.portage_base("0.2.0"), "0.2.0")
        self.assertEqual(pv.image_pv("0.2.0", "202612281330"), "0.2.0_p202612281330")
        self.assertEqual(pv.image_pv("0.2.0", "20261228"), "0.2.0_p20261228")
        for bad in ("0.2.0-dev", "0.2.0-rc1", "0.2", "v0.2.0", ""):
            with self.assertRaises(ValueError, msg=bad):
                pv.portage_base(bad)
        with self.assertRaises(ValueError):
            pv.image_pv("0.2.0", "2026")

    def test_cli_refuses_a_dev_version(self):
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "portage-version.py"), "cargo-version"], capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout.strip()), (0, pv.workspace_version()))

    def test_no_script_cuts_the_version(self):
        files = subprocess.run(["git", "-C", ROOT, "ls-files", "-z"], capture_output=True, text=True, check=True).stdout.split("\0")
        bad = []
        for f in files:
            if not f or f in ALLOWED or f.endswith((".rs", ".md", ".lock", ".json", ".toml", ".txt", ".png", ".svg", ".html")) or f.startswith("docs/"):
                continue
            try:
                with open(os.path.join(ROOT, f), encoding="utf-8") as fh:
                    lines = fh.read().splitlines()
            except (UnicodeDecodeError, OSError):
                continue
            for n, line in enumerate(lines, 1):
                if (READ.search(line) and "Cargo.lock" not in line) or CUT.search(line):
                    bad.append("%s:%d %s" % (f, n, line.strip()[:100]))
        self.assertEqual(bad, [], "a script reads or cuts the workspace version itself (use ci/portage-version.py):\n" + "\n".join(bad))


if __name__ == "__main__":
    unittest.main()
