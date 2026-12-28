import os, shutil, subprocess, sys, tempfile, unittest
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.normpath(os.path.join(HERE, "..", ".."))


def sandbox():
    d = tempfile.mkdtemp()
    os.makedirs(d + "/ci/lanes"); os.makedirs(d + "/.forgejo/workflows")
    shutil.copy(HERE + "/run.py", d + "/ci/lanes/run.py")
    return d


def run(d, *a):
    p = subprocess.run([sys.executable, d + "/ci/lanes/run.py", *a], capture_output=True, text=True)
    return p.returncode, p.stdout


def put(d, path, text):
    os.makedirs(os.path.dirname(d + "/" + path), exist_ok=True)
    open(d + "/" + path, "w").write(text)


class Lanes(unittest.TestCase):
    def setUp(self):
        self.d = sandbox(); self.addCleanup(shutil.rmtree, self.d)
        put(self.d, ".forgejo/workflows/w.yml", "      - run: python3 ci/lanes/run.py t\n")
        put(self.d, "ci/lanes/t.d/a.lane", "# lane: t does a\ntrue\n")

    def test_green(self):
        self.assertEqual(run(self.d, "--check")[0], 0)
        rc, out = run(self.d, "t"); self.assertEqual(rc, 0); self.assertIn("1 ran, 0 failed", out)

    def test_failing_lane_red_but_others_run(self):
        put(self.d, "ci/lanes/t.d/b.lane", "# lane: t fails\nfalse\n")
        put(self.d, "ci/lanes/t.d/c.lane", "# lane: t after\necho ran-c\n")
        rc, out = run(self.d, "t"); self.assertEqual(rc, 1); self.assertIn("ran-c", out); self.assertIn("failed: b", out)

    def test_wrong_extension_is_red(self):
        put(self.d, "ci/lanes/t.d/x.sh", "# lane: t x\ntrue\n")
        self.assertEqual(run(self.d, "t")[0], 1); self.assertEqual(run(self.d, "--check")[0], 1)

    def test_missing_or_wrong_header_is_red(self):
        put(self.d, "ci/lanes/t.d/x.lane", "true\n"); self.assertEqual(run(self.d, "t")[0], 1)
        put(self.d, "ci/lanes/t.d/x.lane", "# lane: other x\ntrue\n"); self.assertEqual(run(self.d, "--check")[0], 1)

    def test_unknown_target_dir_is_red(self):
        put(self.d, "ci/lanes/ghost.d/a.lane", "# lane: ghost a\ntrue\n")
        rc, out = run(self.d, "--check"); self.assertEqual(rc, 1); self.assertIn("ghost", out)

    def test_workflow_target_without_lanes_is_red(self):
        put(self.d, ".forgejo/workflows/v.yml", "      - run: python3 ci/lanes/run.py nolanes\n")
        self.assertEqual(run(self.d, "--check")[0], 1); self.assertEqual(run(self.d, "nolanes")[0], 1)

    def test_empty_target_is_red(self):
        os.remove(self.d + "/ci/lanes/t.d/a.lane")
        self.assertEqual(run(self.d, "t")[0], 1)

    def test_real_tree(self):
        p = subprocess.run([sys.executable, SRC + "/ci/lanes/run.py", "--check"], capture_output=True, text=True, cwd=SRC)
        self.assertEqual(p.returncode, 0, p.stdout)


if __name__ == "__main__":
    unittest.main()
