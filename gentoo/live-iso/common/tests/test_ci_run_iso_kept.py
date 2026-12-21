"""ci-run.sh: PHASE=all builds the ISO in the build step; the later `ISO=` initialisation must not wipe it (nightly 8297: every test was
skipped because [ -n "$ISO" ] was false and the SBOM step ran sbom.py --from-iso "" -> TypeError on root=None)."""
import os
import re
import unittest

SRC = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ci-run.sh")).read()


class IsoKept(unittest.TestCase):
    def test_iso_not_reset_after_build(self):
        build = SRC.index("bash ../build.sh")
        later = [m for m in re.finditer(r"^ISO=(.*)$", SRC, re.M) if m.start() > build]
        self.assertTrue(later)
        for m in later:
            self.assertTrue(m.group(1).startswith("${ISO:-}"), "ISO is reset after the build step: " + m.group(0))


if __name__ == "__main__":
    unittest.main()
