"""Login message + pre-login notice (net-firewall/patronus-motd, full tier): the package carries the SAME generator and notice the
embedded images ship, sshd gets a managed Banner drop-in, the Patronus ebuilds depend on it and the ISO stages and installs it."""
import filecmp
import os
import re
import subprocess
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", "..", ".."))
PKG = os.path.join(ROOT, "gentoo/net-firewall/patronus-motd")
COMMON = os.path.join(ROOT, "ci/embedded-common")
NOTICE = "Authorized use only. Activity on this system is logged and monitored."


def read(p):
    with open(p) as f:
        return f.read()


class Motd(unittest.TestCase):
    def test_package_files_are_the_embedded_files(self):
        for pkg, common in (("patronus-motd", "patronus-motd"), ("issue.net", "issue.net"), ("profile-motd.sh", "profile-motd.sh"),
                            ("motd.initd", "motd.initd"), ("motd.service", "motd.service")):
            self.assertTrue(filecmp.cmp(os.path.join(PKG, "files", pkg), os.path.join(COMMON, common), shallow=False),
                            f"{pkg} differs from ci/embedded-common/{common}: copy it again")

    def test_full_tier_release_file_names_the_package_not_build_unknown(self):
        """The ebuilds write /etc/patronus-release with PATRONUS_* keys (no embedded BUILD key): the login message must name the
        package, not print 'build unknown' (nightly 61153: installed-firstrun login-message-has-version)."""
        import tempfile
        with tempfile.TemporaryDirectory() as r:
            os.makedirs(os.path.join(r, "etc"))
            with open(os.path.join(r, "etc/patronus-release"), "w") as f:
                f.write("PATRONUS_TIER=standard\nPATRONUS_CHANNEL=daily\nPATRONUS_COMMIT=0123456789abcdef\nPATRONUS_PACKAGE=patronus-9999\n")
            out = subprocess.run(["sh", os.path.join(PKG, "files/patronus-motd")], env={**os.environ, "PATRONUS_MOTD_ROOT": r},
                                 capture_output=True, text=True).stdout
        self.assertIn("Version : package patronus-9999 (daily, 012345678)", out)
        self.assertNotIn("build unknown", out)

    def test_notice_text_and_no_names(self):
        self.assertEqual(read(os.path.join(PKG, "files/issue.net")).strip(), NOTICE)

    def test_sshd_dropin(self):
        d = read(os.path.join(PKG, "files/10-patronus-banner.conf"))
        self.assertRegex(d, r"(?m)^Banner /etc/issue\.net$")
        self.assertRegex(d, r"(?m)^PrintMotd no$")

    def test_ebuild_installs_everything(self):
        e = read(os.path.join(PKG, "patronus-motd-1-r10.ebuild"))
        for frag in ("/usr/libexec/patronus", "issue.net", "/etc/profile.d", "/etc/ssh/sshd_config.d", "newinitd", "patronus-motd.service"):
            self.assertIn(frag, e)

    def test_patronus_ebuilds_depend_on_it(self):
        for v in ("9999", "0.2.0"):
            e = read(os.path.join(ROOT, f"gentoo/net-firewall/patronus/patronus-{v}.ebuild"))
            self.assertRegex(e, r'RDEPEND="\s*net-firewall/patronus-motd')

    def test_iso_stages_and_installs_it(self):
        self.assertIn("gentoo/net-firewall/patronus-motd", read(os.path.join(ROOT, "gentoo/live-iso/project/Dockerfile.app")))
        s = read(os.path.join(ROOT, "gentoo/live-iso/project/overlay/usr/libexec/project-image-packages"))
        self.assertIn("net-firewall/patronus-motd::patronus-image", s)

    def test_generator_script_unit_tests(self):
        r = subprocess.run(["sh", os.path.join(COMMON, "tests/motd-test.sh")], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout[-2000:] + r.stderr[-500:])


if __name__ == "__main__":
    unittest.main()
