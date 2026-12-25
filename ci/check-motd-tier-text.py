#!/usr/bin/env python3
"""check-motd-tier-text.py: iso-guard step. The login-message text the nightly's installed-firstrun test wants is READ from the product
(ci/motd_expected.py), so a changed tier word cannot refuse a whole night; this guard proves, in seconds and without a build, that

  1. the image ebuild and the package ebuild write the same PATRONUS_TIER,
  2. the shipped login-message generator renders exactly "Patronus <that tier> tier" for it,
  3. no test scenario types a tier sentence ("Patronus full tier") of its own again.
"""
import glob
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import motd_expected as me  # noqa: E402

bad = []
tier = me.image_tier()
want = f"Patronus {tier} tier"
got = me.expected()
print(f"image tier {tier!r} -> login message header {got!r}")
if got != want:
    bad.append(f"generator renders {got!r} for PATRONUS_TIER={tier}, expected {want!r}")
if me.header("embedded") != "Patronus embedded tier":
    bad.append("generator does not print the tier it is given (embedded)")
lit = re.compile(r"""["'][^"'\n]*Patronus (?:lite|standard|full|embedded) tier""")
for f in sorted(glob.glob(os.path.join(me.ROOT, "tools/vmtest/scenarios/*.py")) + glob.glob(os.path.join(me.ROOT, "gentoo/live-iso/**/*.py"), recursive=True)):
    if os.path.basename(f).startswith("test_"):
        continue   # unit tests of the generator itself name a tier on purpose
    for n, l in enumerate(open(f), 1):
        if lit.search(l):
            bad.append(f"{os.path.relpath(f, me.ROOT)}:{n}: a fixed tier sentence; use ci/motd_expected.py")
for b in bad:
    print("::error::" + b)
sys.exit(1 if bad else 0)
