"""Self-test of the accessibility gate's inputs: pinned axe-core, page list, allowlist hygiene."""
import hashlib
import json
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
CFG = json.load(open(os.path.join(HERE, "a11y-config.json")))
ALLOW = json.load(open(os.path.join(HERE, CFG["allowlist"])))["entries"]


class A11yConfig(unittest.TestCase):
    def test_axe_is_vendored_and_pinned(self):
        src = open(os.path.join(HERE, CFG["axe_file"]), "rb").read()
        self.assertEqual(hashlib.sha256(src).hexdigest(), CFG["axe_sha256"])
        self.assertIn(CFG["axe_version"].encode(), src[:400])
        self.assertTrue(os.path.exists(os.path.join(HERE, "vendor", "LICENSE")))

    def test_ten_pages_both_widths_both_schemes(self):
        ids = [p["id"] for p in CFG["pages"]]
        self.assertGreaterEqual(len(ids), 10)
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(sorted(CFG["viewports"]), ["desktop", "phone"])
        self.assertEqual(sorted(CFG["schemes"]), ["dark", "light"])
        self.assertEqual(CFG["viewports"]["desktop"][0], 1280)
        self.assertEqual(CFG["viewports"]["phone"][0], 390)

    def test_threshold_blocks_serious_and_critical(self):
        self.assertTrue({"serious", "critical"} <= set(CFG["fail_impacts"]))

    def test_allowlist_entries_are_justified(self):
        known = {p["id"] for p in CFG["pages"]} | {"*"}
        for e in ALLOW:
            self.assertTrue(e.get("rule") and e.get("reason") and len(e["reason"]) > 30, e)
            self.assertIn(e.get("page"), known, e)

    def test_feature_pages_name_a_real_feature(self):
        # a page of an optional feature is skipped when the build lacks it: the name must be one
        # /api/features can report, or the page would be skipped forever
        src = open(os.path.join(HERE, "..", "..", "crates", "patronus-web", "src", "routes", "mod.rs")).read()
        block = src.split("let list = built![", 1)[1].split("];", 1)[0]
        known = {x.strip().strip('"') for x in block.split(",") if x.strip()}
        for p in CFG["pages"]:
            if "feature" in p:
                self.assertIn(p["feature"], known, p)


if __name__ == "__main__":
    unittest.main()
