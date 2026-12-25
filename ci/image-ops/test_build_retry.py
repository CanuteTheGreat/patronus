import os, sys, unittest
sys.path.insert(0, os.path.dirname(__file__))
from build_retry import classify

NET = "#12 ERROR: failed to solve: Unavailable: error reading from server: EOF\n"
RUSTC = ("#14 [build 5/9] RUN emerge patronus\n#14 120.3 error[E0425]: cannot find value `x` in this scope\n"
         "#14 120.3   --> crates/a/src/lib.rs:4:5\n#14 125.0 error: could not compile `a` (lib) due to 1 previous error\n"
         "ERROR: failed to solve: process \"/bin/sh -c emerge\" did not complete successfully: exit code: 1\n")


class T(unittest.TestCase):
    def test_network(self):
        self.assertEqual(classify(NET)[0], "transient")

    def test_registry_5xx(self):
        self.assertEqual(classify("failed to copy: httpReadSeeker: received unexpected HTTP status: 503 Service Unavailable\n")[0], "transient")

    def test_compile_not_retried_and_first_error_shown(self):
        k, e = classify(RUSTC)
        self.assertEqual(k, "compile")
        self.assertTrue(e.splitlines()[0].endswith("error[E0425]: cannot find value `x` in this scope"), e)

    def test_compile_wins_over_earlier_network_blip(self):
        self.assertEqual(classify("dial tcp: connection reset by peer\n" + RUSTC)[0], "compile")

    def test_emerge_phase(self):
        self.assertEqual(classify(" * ERROR: dev-lang/rust-1.9 failed (compile phase):\n")[0], "compile")

    def test_unknown_not_retried(self):
        self.assertEqual(classify("something odd\n")[0], "unknown")


if __name__ == "__main__":
    unittest.main()
