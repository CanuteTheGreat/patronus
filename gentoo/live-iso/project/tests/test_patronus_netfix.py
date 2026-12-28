"""patronus-motd -r3 carries the console menu's network pieces to installed boxes: its files are the master copies, byte for byte."""
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
PKG = os.path.join(ROOT, "net-firewall", "patronus-motd")
COMMON = os.path.join(ROOT, "live-iso", "common", "overlay")
LIB = os.path.join(COMMON, "usr", "lib", "live-installer", "liveinst")


def read(p):
    with open(p) as f:
        return f.read()


class Netfix(unittest.TestCase):
    def test_files_are_identical_to_common(self):
        for name, src in (("netdiag.py", LIB), ("netfix.py", LIB), ("netlayout.py", LIB), ("initsys.py", LIB), ("consolemenu.py", LIB)):
            self.assertEqual(read(os.path.join(PKG, "files", "net", name)), read(os.path.join(src, name)), name)
        self.assertEqual(read(os.path.join(PKG, "files", "net", "live-netfix.initd")), read(os.path.join(COMMON, "etc/init.d/live-netfix")))
        self.assertEqual(read(os.path.join(PKG, "files", "net", "live-netfix.service")), read(os.path.join(COMMON, "usr/lib/systemd/system/live-netfix.service")))

    def test_the_ebuild_installs_and_enables_both_inits(self):
        e = read(os.path.join(PKG, "patronus-motd-1-r12.ebuild"))
        for w in ("net/netdiag.py", "net/netfix.py", "net/netlayout.py", "net/initsys.py", "net/consolemenu.py", "live-netfix.initd", "live-netfix.service", "rc-update -q add live-netfix boot",
                  "multi-user.target.wants/live-netfix.service", "liveinst.netfix"):
            self.assertIn(w, e)
        self.assertFalse(os.path.exists(os.path.join(PKG, "patronus-motd-1-r4.ebuild")))
        self.assertFalse(os.path.exists(os.path.join(PKG, "patronus-motd-1-r8.ebuild")))
        self.assertFalse(os.path.exists(os.path.join(PKG, "patronus-motd-1-r11.ebuild")))

    def test_every_imported_liveinst_module_is_shipped(self):
        """-r8 shipped consolemenu.py without netlayout.py, -r11 without initsys.py: ImportError on every box updated from an older image.
        The import CLOSURE of the shipped modules (relative imports, also the ones inside functions) must be shipped; the one module left to the
        image is system.py, the installer's own."""
        import re
        net = os.path.join(PKG, "files", "net")
        shipped = {n[:-3] for n in os.listdir(net) if n.endswith(".py")}
        in_image = {"system"}
        todo, seen = sorted(shipped), set()
        while todo:
            name = todo.pop()
            if name in seen:
                continue
            seen.add(name)
            src = LIB if name not in shipped else net
            text = read(os.path.join(src, name + ".py"))
            mods = set(re.findall(r"^\s*from \. import (\w+)", text, re.M)) | set(re.findall(r"^\s*from \.(\w+) import", text, re.M))
            for mod in sorted(mods):
                self.assertTrue(mod in shipped or mod in in_image, f"{name}.py imports liveinst.{mod}, which patronus-motd does not ship")
                if mod in shipped:
                    todo.append(mod)
        self.assertLessEqual(seen - in_image, shipped)


if __name__ == "__main__":
    unittest.main()
