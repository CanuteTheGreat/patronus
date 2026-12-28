"""ci/plain-update-check.py (vendored from gentoo-binhost): a surprise source build in an image update plan is red; our own ebuilds and -bin are not (2026-12-28)."""
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "plain-update-check.py")
ALLOW = os.path.join(HERE, "plain-update-allow.txt")


def run(plan, allow=ALLOW, today="2026-12-28"):
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "plan.txt")
        open(p, "w").write(plan)
        return subprocess.run([sys.executable, SCRIPT, p, "--allow", allow, "--today", today, "--ignore-repo", "patronus", "--ignore-bin"], capture_output=True, text=True)


class PlainUpdate(unittest.TestCase):
    def test_binaries_ours_and_bin_are_fine(self):
        r = run('[binary  U    ] dev-libs/foo-2::gentoo\n[ebuild  N     ] net-firewall/patronus-x-1::patronus\n[ebuild  N     ] www-client/firefox-bin-130::gentoo\n')
        self.assertEqual(r.returncode, 0, r.stdout)

    def test_a_surprise_compile_is_red(self):
        r = run('[ebuild  U     ] sys-auth/polkit-128-r1::gentoo\n')
        self.assertEqual(r.returncode, 1)
        self.assertIn("sys-auth/polkit", r.stdout)

    def test_the_allow_list_parses(self):
        self.assertEqual(run("").returncode, 0)

    def test_an_allowed_entry_needs_reason_and_date(self):
        with tempfile.TemporaryDirectory() as d:
            a = os.path.join(d, "allow")
            plan = "[ebuild  R     ] sys-fs/zfs-2.4::gentoo\n"
            open(a, "w").write("sys-fs/zfs | kernel module | 2026-12-27\n")
            self.assertEqual(run(plan, a).returncode, 0)
            open(a, "w").write("sys-fs/zfs | | 2026-12-27\n")
            self.assertEqual(run(plan, a).returncode, 1)
            open(a, "w").write("sys-fs/zfs | kernel module | 2026-12-27\n")
            self.assertEqual(run(plan, a, today="2027-06-01").returncode, 1)


if __name__ == "__main__":
    unittest.main()
