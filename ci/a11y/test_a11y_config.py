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

    def test_feature_pages_are_built_into_the_ci_image(self):
        # A page behind a USE flag only exists in the Gentoo Docker image when the workflow's USE_ALL has that flag
        # (the reverse-proxy page 404'd in the gate because USE_ALL lacked reverse-proxy).
        wf = open(os.path.join(HERE, "..", "..", ".forgejo", "workflows", "rust-ci.yml")).read()
        line = next(l for l in wf.splitlines() if l.strip().startswith('USE_ALL="'))
        use_all = set(line.split('"')[1].split())
        for p in CFG["pages"]:
            if p.get("use"):
                self.assertIn(p["use"], use_all, p["id"])
        self.assertIn("use", next(p for p in CFG["pages"] if p["id"] == "reverse-proxy"))
        # intrusion-detection cannot be in USE_ALL (its Suricata/Snort dependency is in no binhost): its pages skip on a 404 instead
        self.assertNotIn("intrusion-detection", use_all)
        for pid in ("ids", "ids-alerts"):
            self.assertTrue(next(p for p in CFG["pages"] if p["id"] == pid).get("skip_if_not_built"), pid)


if __name__ == "__main__":
    unittest.main()
