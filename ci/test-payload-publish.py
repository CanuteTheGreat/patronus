#!/usr/bin/env python3
"""ci/payload-publish.sh `staged` / `check-staged` and the wiring of payload-nightly.yml (2026-12-31): a payload that an earlier run already built for
this very commit is not built again, a damaged staged payload is never reused. (horcrux had the same gap: the same commit and version built twice.)"""
import json, os, shutil, subprocess, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

CURL = r"""#!/usr/bin/env python3
import json, os, sys
url = [x for x in sys.argv[1:] if x.startswith("http")][0]
if "/releases/tags/" not in url:
    sys.stderr.write("stub curl: unexpected " + url + "\n"); sys.exit(22)
if os.environ.get("STUB_DOWN") == "1":
    sys.exit(22)
sys.stdout.write(json.dumps({"assets": json.loads(os.environ.get("STUB_ASSETS", "[]"))}))
"""


def read(*p):
    with open(os.path.join(ROOT, *p)) as f:
        return f.read()


class Staged(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.work = os.path.join(self.t, "work")
        os.makedirs(os.path.join(self.work, "ci"))
        subprocess.run(["git", "init", "-q", "-b", "main", self.work], check=True)
        for f in ("payload-publish.sh", "overlay-aliases-index.sh"):
            shutil.copy(os.path.join(HERE, f), os.path.join(self.work, "ci", f))
        open(os.path.join(self.work, "x"), "w").write("1\n")
        subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", "add", "-A"], cwd=self.work, check=True)
        subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-q", "-m", "c"], cwd=self.work, check=True)
        self.s12 = subprocess.run(["git", "rev-parse", "--short=12", "HEAD"], cwd=self.work, capture_output=True, text=True, check=True).stdout.strip()
        self.bin = os.path.join(self.t, "bin"); os.makedirs(self.bin)
        open(os.path.join(self.bin, "curl"), "w").write(CURL); os.chmod(os.path.join(self.bin, "curl"), 0o755)
        self.out = os.path.join(self.t, "out")

    def tearDown(self):
        shutil.rmtree(self.t)

    def staged(self, assets, **env):
        e = dict(os.environ, PATH=self.bin + ":" + os.environ["PATH"], GITHUB_OUTPUT=self.out, STUB_ASSETS=json.dumps(assets), **env)
        open(self.out, "w").close()
        r = subprocess.run(["bash", "ci/payload-publish.sh", "staged"], cwd=self.work, env=e, capture_output=True, text=True)
        with open(self.out) as f:
            o = dict(l.split("=", 1) for l in f.read().splitlines() if "=" in l)
        return r, o

    def asset(self, arch, s12=None, state="uploaded", size=50_000_000):
        return dict(name="patronus-payload-src-%s-%s.tar.zst" % (s12 or self.s12, arch), state=state, size=size)

    def test_an_architecture_staged_for_this_commit_is_not_built_again(self):
        r, o = self.staged([self.asset("x86_64"), self.asset("aarch64")])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(o, {"built_x86_64": "yes", "built_aarch64": "yes"})
        self.assertIn("not built again", r.stdout)
        r, o = self.staged([self.asset("aarch64")])     # the x86_64 build was the one that failed: only it is built
        self.assertEqual(o, {"built_x86_64": "no", "built_aarch64": "yes"})

    def test_another_commit_a_partial_or_empty_upload_or_no_answer_builds(self):
        self.assertEqual(self.staged([self.asset("x86_64", "0" * 12), self.asset("aarch64", "0" * 12)])[1], {"built_x86_64": "no", "built_aarch64": "no"})
        self.assertEqual(self.staged([self.asset("x86_64", state="starter"), self.asset("aarch64", size=0)])[1], {"built_x86_64": "no", "built_aarch64": "no"})
        self.assertEqual(self.staged([], )[1], {"built_x86_64": "no", "built_aarch64": "no"})
        r, o = self.staged([self.asset("x86_64")], STUB_DOWN="1")     # GitHub does not answer: build (the safe side)
        self.assertEqual((r.returncode, o), (0, {"built_x86_64": "no", "built_aarch64": "no"}))


@unittest.skipUnless(shutil.which("zstd"), "needs zstd")
class CheckStaged(unittest.TestCase):
    def check(self, f):
        return subprocess.run(["bash", os.path.join(HERE, "payload-publish.sh"), "check-staged", f], capture_output=True, text=True)

    def tarball(self, d, name, members, cut=0):
        root = os.path.join(d, "root-" + name)
        for m in members:
            os.makedirs(os.path.dirname(os.path.join(root, m)), exist_ok=True)
            open(os.path.join(root, m), "w").write("x" * 100)
        for i in range(3000):   # a long list: `| grep -q` on it used to close the pipe early
            os.makedirs(os.path.join(root, "files"), exist_ok=True)
            open(os.path.join(root, "files", "f%05d" % i), "w").write("x")
        f = os.path.join(d, name)
        subprocess.run("tar -C %s -c . | zstd -q -1 -o %s" % (root, f), shell=True, check=True)
        if cut:
            data = open(f, "rb").read()
            open(f, "wb").write(data[:-cut])
        return f

    def test_whole_complete_payloads_pass_damaged_or_incomplete_ones_do_not(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(self.check(self.tarball(d, "good.tar.zst", ["bin/patronus-cli", "bin/patronus-web"])).returncode, 0)
            self.assertEqual(self.check(self.tarball(d, "nocli.tar.zst", ["bin/patronus-web"])).returncode, 1)
            self.assertEqual(self.check(self.tarball(d, "cut.tar.zst", ["bin/patronus-cli"], cut=200)).returncode, 1)
            open(os.path.join(d, "empty"), "w").close()
            self.assertEqual(self.check(os.path.join(d, "empty")).returncode, 1)
            self.assertEqual(self.check(os.path.join(d, "missing")).returncode, 1)


class Wiring(unittest.TestCase):
    w = read(".forgejo", "workflows", "payload-nightly.yml")

    def test_built_architectures_are_skipped_and_publish_accepts_a_skipped_build(self):
        self.assertIn("built_x86_64: ${{ steps.s.outputs.built_x86_64 }}", self.w)
        self.assertIn("built_aarch64: ${{ steps.s.outputs.built_aarch64 }}", self.w)
        self.assertIn("needs.gate.outputs.go == 'yes' && needs.gate.outputs.built_x86_64 != 'yes'", self.w)
        self.assertIn("needs.gate.outputs.go == 'yes' && needs.gate.outputs.built_aarch64 != 'yes'", self.w)
        pub = self.w[self.w.index("\n  publish:"):]
        self.assertIn("!cancelled() && needs.gate.outputs.go == 'yes'", pub)
        self.assertIn("needs.build-x86_64.result == 'skipped'", pub)
        self.assertIn("needs.build-aarch64.result == 'skipped'", pub)
        self.assertIn("zstd", pub)   # the staged payload is tested in the publish job

    def test_a_forced_run_also_looks_for_staged_payloads(self):
        gate = self.w[self.w.index("\n  gate:"):self.w.index("\n  build-x86_64:")]
        self.assertIn("payload-publish.sh staged", gate)
        self.assertIn('else bash ci/payload-publish.sh gate; fi', gate)   # no `exit 0` before the staged step

    def test_publish_removes_a_damaged_staged_payload(self):
        s = read("ci", "payload-publish.sh")
        self.assertIn('staged_ok "$f" ||', s)
        self.assertIn('gh_delete_named "$staged"', s)

    def test_valid_yaml(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("no yaml")
        self.assertEqual(list(yaml.safe_load(self.w)["jobs"]), ["gate", "build-x86_64", "build-aarch64", "publish"])


if __name__ == "__main__":
    unittest.main()
