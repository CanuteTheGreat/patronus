"""zfs-kernel-lag.py: the root-on-ZFS lag alarm (no network: kernel.org / OpenZFS data come from files)."""
import json, os, subprocess, sys, tempfile, unittest

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "zfs-kernel-lag.py")


def put(path, text):
    with open(path, "w") as f:
        f.write(text)


def run(lts, stable, maxes, mask=">=sys-fs/zfs-2.4\n>=sys-fs/zfs-kmod-2.4\n"):
    with tempfile.TemporaryDirectory() as d:
        rel = [{"moniker": "longterm", "version": v + ".1"} for v in lts] + [{"moniker": "stable", "version": stable + ".1"}]
        put(f"{d}/rel.json", json.dumps({"releases": rel}))
        put(f"{d}/tags", "".join(f"refs/tags/{t}\n" for t in maxes) + "refs/tags/zfs-2.4.99\n")
        put(f"{d}/mask", mask)
        for t, m in maxes.items():
            os.makedirs(f"{d}/meta/{t}")
            put(f"{d}/meta/{t}/META", f"Name: zfs\nLinux-Maximum: {m}\nLinux-Minimum: 4.18\n")
        env = dict(os.environ, KERNEL_RELEASES_URL=f"{d}/rel.json", ZFS_TAGS=f"{d}/tags", ZFS_META_DIR=f"{d}/meta", ZFS_MASK=f"{d}/mask")
        p = subprocess.run([sys.executable, "-I", SCRIPT], env={k: v for k, v in env.items()}, capture_output=True, text=True)
        return p.returncode, p.stdout + p.stderr


class ZfsKernelLag(unittest.TestCase):
    def test_module_builds_for_newest_lts(self):
        rc, out = run(["6.18", "6.12"], "7.3", {"zfs-2.3.5": "6.17", "zfs-2.3.6": "6.19", "zfs-2.4.2": "7.0"})
        self.assertEqual(rc, 0, out)
        self.assertIn("zfs-2.3.6 supports Linux <= 6.19", out)       # 2.4.x is masked, 2.3.6 is the newest below it
        self.assertIn("info: newest stable kernel 7.3", out)

    def test_lag_is_red_and_says_the_mask_fixes_it(self):
        rc, out = run(["6.18"], "7.3", {"zfs-2.3.5": "6.17", "zfs-2.4.2": "7.0"})
        self.assertEqual(rc, 1)
        self.assertIn("LAG", out); self.assertIn("lifting the mask", out)

    def test_lag_when_not_even_newest_supports(self):
        rc, out = run(["6.18"], "7.3", {"zfs-2.3.5": "6.17", "zfs-2.4.0": "6.18"}, mask=">=sys-fs/zfs-2.4\n")
        self.assertEqual(rc, 1)
        rc, out = run(["7.1"], "7.3", {"zfs-2.3.5": "6.17", "zfs-2.4.0": "6.18"})
        self.assertEqual(rc, 1); self.assertIn("not even the newest OpenZFS", out)

    def test_no_mask_means_newest_allowed(self):
        rc, out = run(["6.18"], "7.3", {"zfs-2.3.5": "6.17", "zfs-2.4.2": "7.0"}, mask="# nothing masked\n")
        self.assertEqual(rc, 0, out)
        self.assertIn("image OpenZFS zfs-2.4.2", out)


if __name__ == "__main__":
    unittest.main()
