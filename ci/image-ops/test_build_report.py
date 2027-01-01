import os, sys, unittest
sys.path.insert(0, os.path.dirname(__file__))
from build_report import report

LOG = """#5 [builder  3/18] RUN emerge-webrsync
#5 CACHED
#18 [builder 10/18] RUN emerge --verbose --autounmask-write --onlydeps net-firewall/patronus
#18 8.1 >>> Emerging (1 of 2) dev-libs/log4cplus-2.1.2-r1::gentoo
#18 60.0 >>> Emerging (2 of 2) dev-libs/boost-1.91.0-r3::gentoo
#18 DONE 2292.4s
#23 [builder 15/18] RUN emerge --verbose net-firewall/patronus
#23 9.0 >>> Emerging (1 of 1) net-firewall/patronus-9999::patronus
#23 DONE 1931.9s
#24 [builder 16/18] RUN useradd
#24 DONE 11.0s
"""


class T(unittest.TestCase):
    def test_layers_and_extra_packages(self):
        r = report(LOG)
        self.assertIn("2292 s", r)
        self.assertIn("CACHED", r)
        self.assertNotIn("useradd", r)  # under 20 s
        self.assertIn("::warning::", r)
        self.assertIn("log4cplus", r)
        self.assertIn("boost", r)
        self.assertEqual(r.count("::warning::"), 1)  # patronus itself is not listed

    def test_clean_build_has_no_warning(self):
        self.assertNotIn("::warning::", report("#23 [builder 15/18] RUN emerge x\n#23 1.0 >>> Emerging (1 of 1) net-firewall/patronus-9999::p\n#23 DONE 100.0s\n"))


if __name__ == "__main__":
    unittest.main()
