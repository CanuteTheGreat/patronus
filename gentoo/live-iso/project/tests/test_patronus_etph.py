"""ETPhoneHome is baked into the standard/full live images (owner standing rule), package-managed and enabled; the embedded exceptions are documented."""
import os, re, tomllib, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", "..", "..", ".."))
PROJECT = os.path.join(HERE, "..")


def read(*p):
    with open(os.path.join(ROOT, *p)) as f:
        return f.read()


class EtphBakedIn(unittest.TestCase):
    def test_ebuild_is_in_the_repo_with_manifest_and_both_inits(self):
        d = os.path.join(ROOT, "gentoo", "net-misc", "etphonehome-bin")
        ebuilds = [f for f in os.listdir(d) if f.endswith(".ebuild")]
        self.assertEqual(len(ebuilds), 1, ebuilds)
        for need in ("Manifest", "metadata.xml", "files/etphonehome.initd", "files/etphonehome.service", "files/etphonehome-run"):
            self.assertTrue(os.path.exists(os.path.join(d, need)), need)
        man = read("gentoo", "net-misc", "etphonehome-bin", "Manifest")
        self.assertIn("_x86_64.ipk", man); self.assertIn("_aarch64_generic.ipk", man)

    def test_version_matches_the_embedded_pin(self):
        ver = re.search(r"etphonehome-bin-(\d+\.\d+\.\d+)\.ebuild", " ".join(os.listdir(os.path.join(ROOT, "gentoo", "net-misc", "etphonehome-bin")))).group(1)
        pin = read("ci", "embedded-aarch64", "ax1800", "etph.pin")
        self.assertIn(f"ETPH_VERSION={ver}", pin, "the live ISO and the AX1800 image carry different ETPhoneHome versions")

    def test_image_build_stages_and_installs_it_through_portage(self):
        self.assertIn("cp -a gentoo/net-misc $P/repo/", read("gentoo", "live-iso", "project", "Dockerfile.app"))
        s = read("gentoo", "live-iso", "project", "overlay", "usr", "libexec", "project-image-packages")
        self.assertIn("net-misc/etphonehome-bin::patronus-image", s)
        self.assertIn('qfile -Cq /usr/sbin/etphonehome', s)
        self.assertIn("x86_64|aarch64)", s)       # only the arches upstream builds for; the other arch drops the service from the profile

    def test_service_is_enabled_by_the_profile(self):
        p = tomllib.load(open(os.path.join(PROJECT, "overlay", "etc", "live-installer", "profile.toml"), "rb"))
        self.assertIn("etphonehome", p["services"])
        self.assertNotIn("etphonehome", p.get("services_optional", []), "baked in means not optional")

    def test_embedded_exception_is_documented_not_silent(self):
        doc = read("docs", "hardware-support.md")
        self.assertIn("Explicit exceptions", doc)
        self.assertIn("GL-AR750S, systemd root on the 16 MiB NOR layout", doc)
        self.assertIn("systemd_known_free_kib", read("profiles", "hw", "ath79-gl-ar750s.toml"))


if __name__ == "__main__":
    unittest.main()
