"""Optional answer-file key [global] wifi_country: validated, kept in the config, stored where the profile says (country_file)."""
import os, sys, tempfile, tomllib, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "common", "overlay", "usr", "lib", "live-installer"))
from liveinst import system  # noqa: E402

with open(os.path.join(HERE, "..", "overlay", "etc", "live-installer", "profile.toml"), "rb") as f:
    PROFILE = tomllib.load(f)
PROFILE.setdefault("default_hostname", "patronus.localdomain")


def cfg(global_extra):
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "a.toml")
        with open(p, "w") as f:
            f.write('[global]\nroot_password_hash = "$6$x"\n' + global_extra + '\n[disk]\ndisks = ["first"]\n')
        return system.config_from_answers(PROFILE, p)


class WifiCountry(unittest.TestCase):
    def test_profile_names_the_country_file(self):
        self.assertEqual(PROFILE["country_file"], "/etc/patronus/country")

    def test_key_is_optional_and_normalised(self):
        self.assertEqual(cfg("")["wifi_country"], "")
        self.assertEqual(cfg('wifi_country = "de"')["wifi_country"], "DE")

    def test_bad_value_is_refused(self):
        for bad in ("DEU", "1A", "00", "D"):
            with self.assertRaises(system.InstallError, msg=bad):
                cfg(f'wifi_country = "{bad}"')


if __name__ == "__main__":
    unittest.main()
