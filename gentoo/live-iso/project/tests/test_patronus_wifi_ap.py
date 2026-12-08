"""Patronus project layer: the Wi-Fi access point (USE=wifi-ap) renders hostapd.conf per segmentation Wi-Fi network and starts
patronus-hostapd, so net-wireless/hostapd must be in the image on every arch and both inits whenever patronus-cli is built with
the wifi-ap default feature (iw comes from the common package list). The real ebuild pulls hostapd through wifi-ap? too."""
import os
import platform
import re
import subprocess
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
PROJECT = os.path.join(HERE, "..")
ROOT = os.path.join(PROJECT, "..", "..", "..")
COMMON = os.path.join(PROJECT, "..", "common")
EBUILD_DIR = os.path.join(PROJECT, "..", "..", "net-firewall", "patronus")
PKG = "net-wireless/hostapd"


def pkglist(init):
    out = subprocess.run(["sh", os.path.join(COMMON, "pkglist.sh"), os.path.join(PROJECT, "packages.txt"),
                          os.path.join(COMMON, "packages.txt")],
                         capture_output=True, text=True, env={**os.environ, "INIT": init}, check=True).stdout
    return out.split()


def _read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


class WifiAp(unittest.TestCase):
    def test_cli_default_features_contain_wifi_ap(self):
        toml = _read(os.path.join(ROOT, "crates", "patronus-cli", "Cargo.toml"))
        m = re.search(r"^default\s*=\s*\[(.*?)\]", toml, re.M | re.S)
        self.assertIsNotNone(m, "patronus-cli has a default feature list")
        self.assertIn('"wifi-ap"', m.group(1))

    def test_hostapd_in_the_image_for_both_inits(self):
        txt = _read(os.path.join(PROJECT, "packages.txt")).splitlines()
        self.assertIn(PKG, txt, "unconditional (every arch)")
        for init in ("openrc", "systemd"):
            pl = pkglist(init)
            self.assertIn(PKG, pl, f"{init} on {platform.machine()}")
            self.assertIn("net-wireless/iw", pl, f"{init}: iw for the AP (project or common list)")

    def test_real_ebuild_pulls_hostapd_with_wifi_ap(self):
        eb = _read(os.path.join(EBUILD_DIR, "patronus-9999.ebuild"))
        self.assertIn("wifi-ap? ( net-wireless/hostapd net-wireless/iw )", eb)


if __name__ == "__main__":
    unittest.main()
