#!/usr/bin/env python3
"""check-motd-tier-text.py: iso-guard step. The login-message text the nightly's installed-firstrun test wants is READ from the product
(ci/motd_expected.py), so a changed tier word cannot refuse a whole night; this guard proves, in seconds and without a build, that

  1. the image ebuild and the package ebuild write the same PATRONUS_TIER,
  2. the shipped login-message generator renders exactly "Patronus <that tier> tier" for it,
  3. the full list of texts the installed-firstrun scenario wants (me.login_wants) is in what the generator prints for a release file
     shaped like the image's (version, web UI URL, role, banner, no install-time leftovers),
  4. no test scenario types a tier sentence ("Patronus full tier") of its own again.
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
# the scenario's own list of wanted texts, against the shipped generator on a release file shaped like the image's
out = me.render("0.2.1")
for w in me.login_wants("0.2.1"):
    if w not in out:
        bad.append(f"the login message of a standard-tier image lacks {w!r}; the generator printed:\n{out}")
if "unknown" in out.split("Version")[1].splitlines()[0]:
    bad.append("the Version line of a image with a full release file says unknown")
for b in me.BAKED:
    if b in out:
        bad.append(f"the login message carries {b!r} from install time")
if me.expected() not in me.render("0.2.1", "issue"):
    bad.append("the console issue text lacks the tier sentence")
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
